//! `qat-scitt-air-verify <case.json> <issuer-sec1-hex>`
//!
//! The case file has `predecessors` and `candidates`, each a list of hex
//! COSE_Sign1 records. Prints one JSON report. Exit 0 when valid, 1 when
//! invalid, and 2 when the input is malformed or unusable.

use std::env;
use std::fs;
use std::process;

use qat_scitt_air_verify::verify_case;
use serde_json::{json, Value};

fn main() {
    let args: Vec<String> = env::args().collect();
    let [_, case_path, issuer_hex] = args.as_slice() else {
        eprintln!("usage: qat-scitt-air-verify <case.json> <issuer-sec1-hex>");
        process::exit(2);
    };
    let case_bytes = fs::read(case_path).unwrap_or_else(|error| {
        eprintln!("cannot read {case_path}: {error}");
        process::exit(2);
    });
    let case: Value = serde_json::from_slice(&case_bytes).unwrap_or_else(|error| {
        eprintln!("case JSON: {error}");
        process::exit(2);
    });
    let predecessors = hex_list(case.get("predecessors"));
    let candidates = hex_list(case.get("candidates"));
    let issuer = hex::decode(issuer_hex).unwrap_or_else(|error| {
        eprintln!("issuer key: {error}");
        process::exit(2);
    });
    let report = verify_case(&predecessors, &candidates, &issuer);
    println!(
        "{}",
        json!({
            "verdict": report.verdict,
            "detail": report.detail,
            "agent_id": report.agent_id,
            "records": report.records,
        })
    );
    let code = match report.verdict.as_str() {
        "valid" => 0,
        "invalid" => 1,
        _ => 2,
    };
    process::exit(code);
}

fn hex_list(value: Option<&Value>) -> Vec<Vec<u8>> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .filter_map(|text| hex::decode(text).ok())
                .collect()
        })
        .unwrap_or_default()
}
