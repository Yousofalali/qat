//! `qat-evidence-verify` detects an evidence format and verifies it.
//!
//! Native use:
//!
//! ```text
//! qat-evidence-verify <evidence> [--trust trust.json] [--key <64 hex>]
//! ```
//!
//! With no path, the command reads stdin. Raw evidence is verified with no
//! trust config and no pinned key. A JSON request is also accepted:
//!
//! ```json
//! {"evidence":"<base64>","trust":{...},"pinned_key":"<64 hex>"}
//! ```
//!
//! The same stdin form is the wasm32-wasip1 entry point. One JSON report is
//! printed. Exit 0 means verified, 1 means failed, and 2 means the input was
//! unknown, unverifiable, or the command line could not be used.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::process;

use base64::Engine;
use qat_evidence_verify::{verify, Options, Report};
use serde_json::Value;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let report = match run(&args) {
        Ok(report) => report,
        Err(detail) => {
            let report = usage_report(&detail);
            print_report(&report);
            process::exit(2);
        }
    };
    let code = report.exit_code();
    print_report(&report);
    process::exit(code);
}

fn run(args: &[String]) -> Result<Report, String> {
    if args.is_empty() {
        return verify_stdin();
    }
    let mut path = None;
    let mut trust_path = None;
    let mut pinned = None;
    let mut keys_path = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--trust" => {
                index += 1;
                let value = args.get(index).ok_or("--trust needs a path")?;
                trust_path = Some(value.clone());
            }
            "--keys" => {
                index += 1;
                let value = args.get(index).ok_or("--keys needs a path")?;
                keys_path = Some(value.clone());
            }
            "--key" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or("--key needs a 64-character hex key")?;
                pinned = Some(value.clone());
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag {flag}"));
            }
            value => {
                if path.is_some() {
                    return Err("only one evidence path is accepted".to_string());
                }
                path = Some(value.to_string());
            }
        }
        index += 1;
    }
    let path =
        path.ok_or("usage: qat-evidence-verify <evidence> [--trust trust.json] [--key <64 hex>]")?;
    let evidence = fs::read(&path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let trust = match trust_path {
        Some(trust_path) => Some(
            fs::read(&trust_path).map_err(|error| format!("cannot read {trust_path}: {error}"))?,
        ),
        None => None,
    };
    let keys = match keys_path {
        Some(keys_path) => Some(
            fs::read(&keys_path).map_err(|error| format!("cannot read {keys_path}: {error}"))?,
        ),
        None => None,
    };
    Ok(verify(
        &evidence,
        &Options {
            trust: trust.as_deref(),
            pinned_key: pinned.as_deref(),
            keys: keys.as_deref(),
        },
    ))
}

fn verify_stdin() -> Result<Report, String> {
    let mut stdin = Vec::new();
    std::io::stdin()
        .read_to_end(&mut stdin)
        .map_err(|error| format!("cannot read stdin: {error}"))?;
    if let Some(request) = parse_request(&stdin)? {
        return Ok(verify(
            &request.evidence,
            &Options {
                trust: request.trust.as_deref(),
                pinned_key: request.pinned_key.as_deref(),
                keys: request.keys.as_deref(),
            },
        ));
    }
    Ok(verify(&stdin, &Options::default()))
}

struct Request {
    evidence: Vec<u8>,
    trust: Option<Vec<u8>>,
    pinned_key: Option<String>,
    keys: Option<Vec<u8>>,
}

fn parse_request(stdin: &[u8]) -> Result<Option<Request>, String> {
    let Ok(text) = std::str::from_utf8(stdin) else {
        return Ok(None);
    };
    let trimmed = text.trim_start();
    if !trimmed.starts_with('{') {
        return Ok(None);
    }
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return Ok(None);
    };
    let Some(object) = value.as_object() else {
        return Ok(None);
    };
    if !object.contains_key("evidence") {
        return Ok(None);
    }
    let evidence_b64 = object
        .get("evidence")
        .and_then(Value::as_str)
        .ok_or("request evidence must be a base64 string")?;
    let evidence = base64::engine::general_purpose::STANDARD
        .decode(evidence_b64)
        .map_err(|error| format!("request evidence is not base64: {error}"))?;
    let trust = match object.get("trust") {
        None | Some(Value::Null) => None,
        Some(trust) => {
            Some(serde_json::to_vec(trust).map_err(|error| format!("request trust: {error}"))?)
        }
    };
    let pinned_key = match object.get("pinned_key") {
        None | Some(Value::Null) => None,
        Some(Value::String(key)) => Some(key.clone()),
        Some(_) => return Err("request pinned_key must be a string".to_string()),
    };
    let keys = match object.get("keys") {
        None | Some(Value::Null) => None,
        Some(keys) => {
            Some(serde_json::to_vec(keys).map_err(|error| format!("request keys: {error}"))?)
        }
    };
    Ok(Some(Request {
        evidence,
        trust,
        pinned_key,
        keys,
    }))
}

fn usage_report(detail: &str) -> Report {
    Report {
        schema: qat_evidence_verify::REPORT_SCHEMA,
        format: None,
        verdict: "unknown",
        detail: detail.to_string(),
        established: qat_evidence_verify::Established {
            signer: unset("the command line could not be used"),
            key_pinned: unset("the command line could not be used"),
            log_complete: unset("the command line could not be used"),
            time_externally_witnessed: unset("the command line could not be used"),
        },
    }
}

fn unset(detail: &str) -> qat_evidence_verify::Claim {
    qat_evidence_verify::Claim {
        established: false,
        value: None,
        detail: detail.to_string(),
    }
}

fn print_report(report: &Report) {
    let mut stdout = std::io::stdout();
    let body = serde_json::to_vec(report).unwrap_or_else(|_| {
        b"{\"schema\":\"qat-evidence-report/1\",\"format\":null,\"verdict\":\"unknown\",\"detail\":\"report could not be serialized\",\"established\":{}}".to_vec()
    });
    let _ = stdout.write_all(&body);
    let _ = stdout.write_all(b"\n");
}
