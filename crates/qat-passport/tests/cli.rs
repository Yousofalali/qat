use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::tempdir;

const BIN: &str = env!("CARGO_BIN_EXE_qat-passport");
const T0: &str = "1800000000";
const T_VALID: &str = "1800000100";
const T_EXPIRED: &str = "1802592000";

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("spawn qat-passport")
}

fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON: {error}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn text(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn cli_full_issue_disclosure_range_presentation_and_verify_flow() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let spec_path = root.join("spec.json");
    let request_path = root.join("request.json");
    fs::write(&spec_path, include_str!("../examples/spec.standard.json")).unwrap();
    fs::write(
        &request_path,
        include_str!("../examples/request.combined.json"),
    )
    .unwrap();
    let spec = spec_path.to_str().unwrap();
    let request = request_path.to_str().unwrap();
    let root_dir = root.to_str().unwrap();

    // keygen
    let seed_path = root.join("issuer.hex");
    let public_path = root.join("issuer.pub");
    let keygen = run(&[
        "keygen",
        "--seed-out",
        seed_path.to_str().unwrap(),
        "--public-out",
        public_path.to_str().unwrap(),
    ]);
    assert!(keygen.status.success(), "keygen failed");
    let keygen_json = stdout_json(&keygen);
    let seed = keygen_json["seed"].as_str().unwrap().to_string();
    assert_eq!(seed.len(), 64);
    assert_eq!(text(&seed_path).trim(), seed);
    let public_key = keygen_json["public_key"].as_str().unwrap().to_string();
    assert_eq!(text(&public_path).trim(), public_key);

    let other_public_path = root.join("other.pub");
    let other_keygen = run(&[
        "keygen",
        "--public-out",
        other_public_path.to_str().unwrap(),
    ]);
    assert!(other_keygen.status.success());
    let other_public = text(&other_public_path).trim().to_string();
    assert_ne!(other_public, public_key);

    // issue using the seed as direct hex
    let issue = run(&[
        "issue",
        "--spec",
        spec,
        "--issuer-key",
        &seed,
        "--issued-at",
        T0,
        "--out-dir",
        root_dir,
    ]);
    assert!(
        issue.status.success(),
        "issue failed: {}",
        String::from_utf8_lossy(&issue.stderr)
    );
    let issue_json = stdout_json(&issue);
    let issuer_root = issue_json["issuer_root"].as_str().unwrap().to_string();
    assert_eq!(issuer_root.len(), 64);
    assert_eq!(issue_json["attributes"], 3);
    assert_eq!(issue_json["numeric_private"], 2);
    let passport_path = root.join("passport.json");
    let openings_path = root.join("openings.json");
    assert!(passport_path.exists());
    assert!(openings_path.exists());
    let passport: Value = serde_json::from_str(&text(&passport_path)).unwrap();
    assert_eq!(passport["schema"], "qat-passport/2");
    assert_eq!(passport["issuer_root"], issuer_root);
    let openings: Value = serde_json::from_str(&text(&openings_path)).unwrap();
    assert_eq!(openings["openings"].as_array().unwrap().len(), 2);
    assert_eq!(openings["openings"][0]["path"], "clearance");

    // issue using a key file
    let second_dir = root.join("second");
    fs::create_dir_all(&second_dir).unwrap();
    let issue_file_key = run(&[
        "issue",
        "--spec",
        spec,
        "--issuer-key",
        seed_path.to_str().unwrap(),
        "--issued-at",
        T0,
        "--out-dir",
        second_dir.to_str().unwrap(),
    ]);
    assert!(issue_file_key.status.success());

    // selective disclosure (plaintext, no passport needed by verify)
    let disclosure_path = root.join("disclosure.json");
    let disclosure = run(&[
        "prove-disclosure",
        "--passport",
        passport_path.to_str().unwrap(),
        "--path",
        "jurisdiction",
        "--out",
        disclosure_path.to_str().unwrap(),
        "--nonce",
        "cli-disclosure-nonce",
    ]);
    assert!(
        disclosure.status.success(),
        "prove-disclosure failed: {}",
        String::from_utf8_lossy(&disclosure.stderr)
    );
    let disclosure_value: Value = serde_json::from_str(&text(&disclosure_path)).unwrap();
    assert_eq!(disclosure_value["schema"], "qat-passport.disclosure/1");
    assert_eq!(disclosure_value["proof_path"], "jurisdiction");
    assert_eq!(disclosure_value["reveals"][0]["value"], "JO");
    assert_eq!(disclosure_value["nonce"], "cli-disclosure-nonce");

    let verify_disclosure = run(&[
        "verify",
        disclosure_path.to_str().unwrap(),
        "--now",
        T_VALID,
        "--issuer-public-key",
        &public_key,
        "--expected-root",
        &issuer_root,
        "--expected-nonce",
        "cli-disclosure-nonce",
    ]);
    assert_eq!(
        verify_disclosure.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&verify_disclosure.stderr)
    );
    let report = stdout_json(&verify_disclosure);
    assert_eq!(report["verdict"], "valid");
    assert_eq!(report["issuer_signature_valid"], true);
    assert_eq!(report["merkle_inclusion_valid"], true);
    assert_eq!(report["zk_range_proof_valid"], false);
    assert_eq!(report["zero_knowledge"], false);
    assert_eq!(report["disclosures_are_plaintext"], true);
    assert_eq!(report["expired"], false);
    assert_eq!(report["mode"], "disclosure");

    let wrong_nonce = run(&[
        "verify",
        disclosure_path.to_str().unwrap(),
        "--now",
        T_VALID,
        "--expected-nonce",
        "wrong-nonce",
    ]);
    assert_eq!(wrong_nonce.status.code(), Some(1));
    let report = stdout_json(&wrong_nonce);
    assert_eq!(report["verdict"], "invalid");
    assert_eq!(report["checks"]["expected_nonce_matches"], false);

    // zero-knowledge range proof
    let range_path = root.join("range.json");
    let range = run(&[
        "prove-range",
        "--passport",
        passport_path.to_str().unwrap(),
        "--openings",
        openings_path.to_str().unwrap(),
        "--path",
        "clearance",
        "--min",
        "3",
        "--max",
        "10",
        "--out",
        range_path.to_str().unwrap(),
    ]);
    assert!(
        range.status.success(),
        "prove-range failed: {}",
        String::from_utf8_lossy(&range.stderr)
    );
    let range_text = text(&range_path);
    assert!(!range_text.contains("\"value\""));
    assert!(!range_text.contains("\"blinding\""));
    assert!(!range_text.contains("\"openings\""));
    let range_value: Value = serde_json::from_str(&range_text).unwrap();
    assert_eq!(range_value["schema"], "qat-passport.range/1");
    assert_eq!(range_value["path"], "clearance");
    assert_eq!(range_value["bits"], 8);

    let verify_range = run(&[
        "verify",
        range_path.to_str().unwrap(),
        "--now",
        T_VALID,
        "--issuer-public-key",
        &public_key,
        "--expected-root",
        &issuer_root,
    ]);
    assert_eq!(verify_range.status.code(), Some(0));
    let report = stdout_json(&verify_range);
    assert_eq!(report["verdict"], "valid");
    assert_eq!(report["mode"], "zk_range");
    assert_eq!(report["issuer_signature_valid"], true);
    assert_eq!(report["merkle_inclusion_valid"], true);
    assert_eq!(report["zk_range_proof_valid"], true);
    assert_eq!(report["zero_knowledge"], true);
    assert_eq!(report["disclosures_are_plaintext"], false);
    assert_eq!(report["expired"], false);

    // expired passport is rejected with expired=true
    let verify_expired = run(&["verify", range_path.to_str().unwrap(), "--now", T_EXPIRED]);
    assert_eq!(verify_expired.status.code(), Some(1));
    let report = stdout_json(&verify_expired);
    assert_eq!(report["verdict"], "invalid");
    assert_eq!(report["expired"], true);
    assert_eq!(report["zero_knowledge"], false);

    // wrong issuer pin is rejected
    let verify_wrong_key = run(&[
        "verify",
        range_path.to_str().unwrap(),
        "--now",
        T_VALID,
        "--issuer-public-key",
        &other_public,
    ]);
    assert_eq!(verify_wrong_key.status.code(), Some(1));
    let report = stdout_json(&verify_wrong_key);
    assert_eq!(report["verdict"], "invalid");
    assert_eq!(report["checks"]["expected_issuer_matches"], false);

    // unsatisfied predicate is refused at prove time
    let unsatisfied = run(&[
        "prove-range",
        "--passport",
        passport_path.to_str().unwrap(),
        "--openings",
        openings_path.to_str().unwrap(),
        "--path",
        "clearance",
        "--min",
        "6",
        "--max",
        "10",
        "--out",
        root.join("unsatisfied.json").to_str().unwrap(),
    ]);
    assert!(!unsatisfied.status.success());
    assert!(
        String::from_utf8_lossy(&unsatisfied.stderr).contains("does not satisfy predicate"),
        "stderr: {}",
        String::from_utf8_lossy(&unsatisfied.stderr)
    );
    assert!(!root.join("unsatisfied.json").exists());

    // tampered range proof fails verification
    let mut tampered = range_value.clone();
    let proof_upper = tampered["proof_upper"].as_str().unwrap();
    let flipped = format!(
        "{}{}",
        if proof_upper.starts_with('0') {
            "1"
        } else {
            "0"
        },
        &proof_upper[1..]
    );
    tampered["proof_upper"] = Value::String(flipped);
    let tampered_path = root.join("range-tampered.json");
    fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let verify_tampered = run(&["verify", tampered_path.to_str().unwrap(), "--now", T_VALID]);
    assert_eq!(verify_tampered.status.code(), Some(1));
    let report = stdout_json(&verify_tampered);
    assert_eq!(report["verdict"], "invalid");
    assert_eq!(report["zk_range_proof_valid"], false);
    assert_eq!(report["zero_knowledge"], false);

    // combined presentation: one public disclosure + two range proofs
    let presentation_path = root.join("presentation.json");
    let presentation = run(&[
        "prove",
        "--passport",
        passport_path.to_str().unwrap(),
        "--openings",
        openings_path.to_str().unwrap(),
        "--request",
        request,
        "--out",
        presentation_path.to_str().unwrap(),
        "--nonce",
        "cli-presentation-nonce",
    ]);
    assert!(
        presentation.status.success(),
        "prove failed: {}",
        String::from_utf8_lossy(&presentation.stderr)
    );
    let presentation_value: Value = serde_json::from_str(&text(&presentation_path)).unwrap();
    assert_eq!(presentation_value["schema"], "qat-passport.presentation/1");
    assert_eq!(
        presentation_value["disclosures"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        presentation_value["range_proofs"].as_array().unwrap().len(),
        2
    );
    let verify_presentation = run(&[
        "verify",
        presentation_path.to_str().unwrap(),
        "--now",
        T_VALID,
    ]);
    assert_eq!(verify_presentation.status.code(), Some(0));
    let report = stdout_json(&verify_presentation);
    assert_eq!(report["verdict"], "valid");
    assert_eq!(report["mode"], "presentation");
    assert_eq!(report["zero_knowledge"], false);
    assert_eq!(report["disclosures_are_plaintext"], true);
    assert_eq!(report["zk_range_proof_valid"], true);
    assert_eq!(report["range_count"], 2);
    assert_eq!(report["disclosure_count"], 1);

    // flag-form verify input alias
    let flag_verify = run(&[
        "verify",
        "--presentation",
        presentation_path.to_str().unwrap(),
        "--now",
        T_VALID,
    ]);
    assert_eq!(flag_verify.status.code(), Some(0));
    assert_eq!(stdout_json(&flag_verify)["verdict"], "valid");

    // missing file yields usage/I/O error code 2
    let missing = run(&["verify", root.join("does-not-exist.json").to_str().unwrap()]);
    assert_eq!(missing.status.code(), Some(2));
}
