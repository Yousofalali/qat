//! Score this verifier against the Tracekit conformance kit cases copied into
//! `testdata/`. Each case must match the kit's exit code, verdict, assurance
//! level on success, and first failed check. Tampered cases must fail.

use std::fs;
use std::path::{Path, PathBuf};

use qat_tracekit_verify::verify;
use serde_json::Value;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/tracekit")
}

fn resolve(root: &Path, relative: &str) -> PathBuf {
    root.join(relative)
}

fn verdict(integrity: &str) -> String {
    if let Some(rest) = integrity.strip_prefix("VERIFIED TO HEAD ") {
        if let Some(head) = rest.strip_suffix(" (open)") {
            return format!("VERIFIED TO HEAD {head}");
        }
    }
    if let Some(rest) = integrity.strip_prefix("VERIFIED (") {
        if let Some(count) = rest.strip_suffix(" run(s) open)") {
            return format!("VERIFIED, {count} OPEN");
        }
    }
    if integrity.starts_with("UNVERIFIABLE") {
        "UNVERIFIABLE".to_string()
    } else {
        integrity.to_string()
    }
}

fn version(text: &str) -> Vec<u32> {
    text.split('.').map(|part| part.parse().unwrap()).collect()
}

#[test]
fn conformance_kit_cases_match_expected_verdicts() {
    let root = testdata();
    let cases: Value =
        serde_json::from_slice(&fs::read(root.join("kit/cases.json")).unwrap()).unwrap();
    let cases = cases["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 160);

    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let bundle = fs::read(resolve(&root, case["input"].as_str().unwrap())).unwrap();
        let trust = fs::read(resolve(&root, case["trust"].as_str().unwrap())).unwrap();
        let report = verify(&bundle, &trust);
        let got_verdict = verdict(&report.integrity);
        let failed: Vec<&str> = report
            .checks
            .iter()
            .filter(|check| check.status == "fail")
            .map(|check| check.check.as_str())
            .collect();

        let unverifiable = report.exit_code == 2 && got_verdict == "UNVERIFIABLE";
        let needs_newer = case
            .get("needs")
            .and_then(Value::as_str)
            .map(|needs| version(needs) > version(qat_tracekit_verify::FORMAT_VERSION))
            .unwrap_or(false);
        if needs_newer {
            if !unverifiable {
                failures.push(format!("{name}: needs a newer format, got {got_verdict}"));
            }
            continue;
        }
        if case.get("addon").is_some() && unverifiable {
            continue;
        }

        let want_exit = case["exit"].as_i64().unwrap() as i32;
        let want_verdict = case["verdict"].as_str().unwrap();
        let want_level = if want_exit == 0 {
            case["level"].as_str()
        } else {
            None
        };
        let got_level = if report.exit_code == 0 {
            Some(report.assurance.split(';').next().unwrap().trim())
        } else {
            None
        };
        if report.exit_code != want_exit || got_verdict != want_verdict || got_level != want_level {
            failures.push(format!(
                "{name}: want exit {want_exit} {want_verdict} {want_level:?}, got {} {got_verdict} {got_level:?}",
                report.exit_code
            ));
            continue;
        }
        if let Some(want_failed) = case["failed_check"].as_array() {
            let allowed: Vec<&str> = want_failed.iter().filter_map(Value::as_str).collect();
            if failed
                .first()
                .map(|check| !allowed.contains(check))
                .unwrap_or(true)
            {
                failures.push(format!(
                    "{name}: first failed check {:?}, want one of {allowed:?}",
                    failed.first()
                ));
            }
        } else if want_exit != 0 {
            failures.push(format!("{name}: failed case has no failed_check"));
        } else if !failed.is_empty() {
            failures.push(format!("{name}: verified case failed {failed:?}"));
        }

        // A tampered bundle must not verify.
        if want_exit != 0 && report.exit_code == 0 {
            failures.push(format!("{name}: tampered bundle verified"));
        }
    }

    assert!(
        failures.is_empty(),
        "{} kit case(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
