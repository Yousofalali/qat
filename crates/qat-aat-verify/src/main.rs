//! `qat-aat-verify <trail> [--keys keys.json]`
//!
//! Prints one JSON report. Exit 0 when the chain verifies, 1 when a check
//! fails, and 2 when the trail or the keys cannot be used.

use std::env;
use std::fs;
use std::process;

use qat_aat_verify::verify;
use serde_json::json;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut trail_path = None;
    let mut keys_path = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--keys" => {
                index += 1;
                let Some(path) = args.get(index) else {
                    eprintln!("--keys needs a path");
                    process::exit(2);
                };
                keys_path = Some(path.clone());
            }
            flag if flag.starts_with('-') => {
                eprintln!("unknown flag {flag}");
                process::exit(2);
            }
            path => trail_path = Some(path.to_string()),
        }
        index += 1;
    }
    let Some(trail_path) = trail_path else {
        eprintln!("usage: qat-aat-verify <trail> [--keys keys.json]");
        process::exit(2);
    };
    let trail = match fs::read(&trail_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("cannot read {trail_path}: {error}");
            process::exit(2);
        }
    };
    let keys = match keys_path {
        Some(path) => match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("cannot read {path}: {error}");
                process::exit(2);
            }
        },
        None => Vec::new(),
    };
    let report = verify(&trail, &keys);
    let body = json!({
        "verdict": report.verdict,
        "detail": report.detail,
        "signers": report.signers,
        "key_pinned": report.key_pinned,
        "log_complete": report.log_complete,
        "time_externally_witnessed": report.time_externally_witnessed,
        "records": report.records,
    });
    println!("{body}");
    let code = match report.verdict.as_str() {
        "verified" => 0,
        "failed" => 1,
        _ => 2,
    };
    process::exit(code);
}
