//! `qat_verify` — stdin → one JSON verification report on stdout.
//!
//! This is the wasm32-wasip1 entry point used by `docs/verify.html` (through
//! the shared `docs/wasm/verify_shim.js` preview1 shim) and the native headless
//! smoke harness. It reads one `.qat-proof` JSON document from stdin, prints
//! exactly one compact JSON object and exits:
//!
//! * `0` — pinned full pass: every check passed and `QAT_PUBLIC_KEY` matches;
//! * `2` — self-consistent only: every check passed, and no pin was supplied;
//! * `1` — invalid, unparseable, or pinned to a different key.
//!
//! The top-level contract is:
//!
//! ```json
//! {"ok":true,"records":7,"head":"<hex>","verified":true,"errors":[],"first_invalid":null}
//!
//! `ok` and `verified` are true only for a pinned full pass. Set
//! `QAT_PUBLIC_KEY` to the 64-hex ledger key. Without it, a self-consistent
//! proof prints `ok: false`, `trust: "unpinned"`, and exits 2.
//! ```
//!
//! `first_invalid` is `{position, sequence, id, record_type, reason}` for a
//! record-local failure, or `{position:null, sequence:null, id:null,
//! record_type:null, reason}` for a bundle/parse-level failure, including a
//! pin mismatch on an otherwise self-consistent proof. It is `null` for a
//! pinned full pass and for an unpinned self-consistent proof.
//!
//! The same object also carries the richer `qat-verify-report/1` fields used
//! by the browser inspector: `schema`, `verifier`, `verdict`, `error`,
//! `format`, `issued_at_us`, `ledger_public_key`, `bundle_hash`,
//! `computed_bundle_hash`, `snapshot`, `checks`, `record_reports`,
//! `flagged_records` and `issues`. (`records` is the count required by the
//! top-level contract; the per-record detail rows are `record_reports`.)
//!
//! No files are opened, no network is touched, no `QAT_HOME` or private key is
//! read: the document on stdin is the entire input.

use std::io::{Read, Write};

use serde_json::{json, Map, Value};

use qat_verify_wasm::{inspect_json_with_public_key, VerifyReport};

const FALLBACK_REPORT: &str = concat!(
    "{\"ok\":false,\"records\":0,\"head\":\"\",\"verified\":false,",
    "\"errors\":[\"verifier could not serialize its report\"],",
    "\"first_invalid\":{\"position\":null,\"sequence\":null,\"id\":null,",
    "\"record_type\":null,\"reason\":\"verifier could not serialize its report\"}}"
);

/// The first failing record (one-based position), or the bundle/parse failure.
fn first_invalid(report: &VerifyReport) -> Value {
    if report.ok || (report.self_consistent && report.trust == "unpinned") {
        return Value::Null;
    }
    for position in &report.flagged_records {
        if let Some(record) = report
            .records
            .iter()
            .find(|record| record.position == *position)
        {
            let reason = record
                .issues
                .first()
                .cloned()
                .or_else(|| report.error.clone())
                .unwrap_or_else(|| "record failed verification".to_string());
            return json!({
                "position": record.position,
                "sequence": record.seq,
                "id": record.id,
                "record_type": record.record_type,
                "reason": reason,
            });
        }
    }
    let reason = report
        .error
        .clone()
        .or_else(|| report.issues.first().cloned())
        .unwrap_or_else(|| "verification failed".to_string());
    json!({
        "position": null,
        "sequence": null,
        "id": null,
        "record_type": null,
        "reason": reason,
    })
}

/// Merge the six-key stdin/stdout contract with the rich
/// `qat-verify-report/1` report. `records` stays the required integer count;
/// the per-record rows move to `record_reports`.
fn contract_report(report: &VerifyReport) -> Value {
    let rich = match serde_json::to_value(report) {
        Ok(Value::Object(map)) => map,
        _ => return serde_json::from_str(FALLBACK_REPORT).unwrap_or(Value::Null),
    };
    let mut object: Map<String, Value> = rich;
    let record_reports = object
        .remove("records")
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let record_count = record_reports.as_array().map_or(0, Vec::len);
    let head = report
        .snapshot
        .as_ref()
        .map_or_else(String::new, |snapshot| snapshot.head.clone());
    // `issues` holds chain diagnostics. A pin mismatch leaves the chain intact,
    // so the reason lives in `error` and must still reach `errors`.
    let errors: Vec<String> = if report.issues.is_empty() {
        report.error.iter().cloned().collect()
    } else {
        report.issues.clone()
    };
    let verified = report.ok;

    object.insert("ok".to_string(), Value::Bool(report.ok));
    object.insert(
        "self_consistent".to_string(),
        Value::Bool(report.self_consistent),
    );
    object.insert(
        "identity_verified".to_string(),
        Value::Bool(report.identity_verified),
    );
    object.insert("trust".to_string(), Value::String(report.trust.to_string()));
    object.insert("records".to_string(), json!(record_count));
    object.insert("head".to_string(), Value::String(head));
    object.insert("verified".to_string(), Value::Bool(verified));
    object.insert("errors".to_string(), json!(errors));
    object.insert("first_invalid".to_string(), first_invalid(report));
    object.insert("record_reports".to_string(), record_reports);
    Value::Object(object)
}

fn main() {
    let pinned = std::env::var("QAT_PUBLIC_KEY").ok();
    let pinned = pinned
        .as_deref()
        .map(str::trim)
        .filter(|key| !key.is_empty());
    let mut bytes = Vec::new();
    let report = match std::io::stdin().read_to_end(&mut bytes) {
        Ok(_) => match String::from_utf8(bytes) {
            Ok(text) => inspect_json_with_public_key(&text, pinned),
            Err(error) => VerifyReport::for_error(format!(
                "record codec error: cannot parse sijill proof JSON: input is not valid UTF-8 ({error})"
            )),
        },
        Err(error) => VerifyReport::for_error(format!("cannot read stdin: {error}")),
    };

    // Exit 0 only for a pinned full pass. A self-consistent unpinned proof
    // exits 2. Invalid proofs, pin mismatches, and parse errors exit 1.
    let code = if report.ok {
        0
    } else if report.self_consistent && report.trust == "unpinned" {
        2
    } else {
        1
    };

    let text = serde_json::to_string(&contract_report(&report))
        .unwrap_or_else(|_| FALLBACK_REPORT.to_string());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.write_all(b"\n");
    let _ = out.flush();
    std::process::exit(code);
}
