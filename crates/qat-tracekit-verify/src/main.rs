//! `qat-tracekit-verify <bundle> <trust.json>`
//!
//! Prints one JSON object the Tracekit conformance kit can score:
//! `{"exit_code", "integrity", "assurance", "checks": [{"check", "status"}]}`.
//! Exit 0 when the bundle verifies, 1 when a check fails, 2 when the bundle or
//! the trust config cannot be used.

use std::env;
use std::fs;
use std::process;

use qat_tracekit_verify::verify;
use serde_json::json;

fn main() {
    let args: Vec<String> = env::args().collect();
    let (bundle_path, trust_path) = match args.as_slice() {
        [_, bundle, trust] => (bundle, trust),
        [_, flag, bundle, trust] if flag == "--json" => (bundle, trust),
        _ => {
            eprintln!("usage: qat-tracekit-verify [--json] <bundle> <trust.json>");
            process::exit(2);
        }
    };
    let bundle = match fs::read(bundle_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            print_early(&format!("cannot read bundle: {error}"));
            process::exit(2);
        }
    };
    let trust = match fs::read(trust_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            print_early(&format!("cannot read trust config: {error}"));
            process::exit(2);
        }
    };
    let report = verify(&bundle, &trust);
    let checks: Vec<_> = report
        .checks
        .iter()
        .map(|check| {
            json!({
                "check": check.check,
                "status": check.status,
                "detail": check.detail,
            })
        })
        .collect();
    let body = json!({
        "exit_code": report.exit_code,
        "integrity": report.integrity,
        "assurance": report.assurance,
        "checks": checks,
    });
    println!("{body}");
    process::exit(report.exit_code);
}

fn print_early(reason: &str) {
    let body = json!({
        "exit_code": 2,
        "integrity": "UNUSABLE BUNDLE",
        "assurance": "not rated (the bundle failed verification).",
        "checks": [{"check": "bundle readable", "status": "fail", "detail": reason}],
    });
    println!("{body}");
}
