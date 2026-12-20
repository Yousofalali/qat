use std::fs;
use std::path::PathBuf;

use qat_scitt_air_verify::cbor::decode;
use qat_scitt_air_verify::verify_case;
use serde_json::Value;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata")
}

fn issuer() -> Vec<u8> {
    let manifest: Value =
        serde_json::from_slice(&fs::read(testdata().join("cases.json")).unwrap()).unwrap();
    let x = hex::decode(manifest["key"]["x"].as_str().unwrap()).unwrap();
    let y = hex::decode(manifest["key"]["y"].as_str().unwrap()).unwrap();
    let mut sec1 = vec![0x04];
    sec1.extend(x);
    sec1.extend(y);
    sec1
}

fn records(case: &Value, field: &str) -> Vec<Vec<u8>> {
    case.get(field)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| hex::decode(item.as_str().unwrap()).unwrap())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn published_air_cases_match_expected_verdicts() {
    let manifest: Value =
        serde_json::from_slice(&fs::read(testdata().join("cases.json")).unwrap()).unwrap();
    let issuer = issuer();
    let mut failures = Vec::new();
    for case in manifest["cases"].as_array().unwrap() {
        let slug = case["slug"].as_str().unwrap();
        let path = testdata().join(case["file"].as_str().unwrap());
        let body: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let report = verify_case(
            &records(&body, "predecessors"),
            &records(&body, "candidates"),
            &issuer,
        );
        let expected = case["expected"].as_str().unwrap();
        if report.verdict != expected {
            failures.push(format!(
                "{slug}: expected {expected}, got {} ({})",
                report.verdict, report.detail
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn each_reject_case_fails_for_its_stated_reason() {
    let manifest: Value =
        serde_json::from_slice(&fs::read(testdata().join("cases.json")).unwrap()).unwrap();
    let issuer = issuer();
    let mut failures = Vec::new();
    for case in manifest["cases"].as_array().unwrap() {
        if case["kind"] != "reject" {
            continue;
        }
        let slug = case["slug"].as_str().unwrap();
        let code = case["codes"][0].as_str().unwrap();
        let body: Value = serde_json::from_slice(
            &fs::read(testdata().join(case["file"].as_str().unwrap())).unwrap(),
        )
        .unwrap();
        let report = verify_case(
            &records(&body, "predecessors"),
            &records(&body, "candidates"),
            &issuer,
        );
        let expected = case["expected"].as_str().unwrap();
        if report.verdict != expected || !report.detail.contains(code) {
            failures.push(format!(
                "{slug}: expected {expected} containing {code}, got {} ({})",
                report.verdict, report.detail
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn oversized_cbor_array_length_is_rejected_without_reserving() {
    let error = decode(&[0x9a, 0xff, 0xff, 0xff, 0xff]).unwrap_err();
    assert!(error.contains("exceeds the remaining input"), "{error}");
}
