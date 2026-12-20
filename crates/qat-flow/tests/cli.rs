use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const SAMPLE: &str = "docs/wasm/sample.qat-proof";
const WARGAME: &str = "crates/qat-cli/tests/fixtures/wargame-v1.2.0.qat-proof";
const FIXTURE: &str = "crates/qat-flow/tests/fixtures/confused-deputy.qat-proof";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("repository root")
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qat-flow"))
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("qat-flow binary should start")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout must be UTF-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr must be UTF-8")
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_str(&stdout(output)).expect("stdout must be one JSON document")
}

#[test]
fn check_sample_is_clean_in_text_and_json() {
    let text = run(&["check", "--proof", SAMPLE]);
    assert_eq!(text.status.code(), Some(0), "stderr: {}", stderr(&text));
    let text = stdout(&text);
    assert!(text.contains("qat-flow check: OK"), "{text}");
    assert!(text.contains("records 7 (4 nodes, 3 edges)"), "{text}");
    assert!(text.contains("egress sinks: 0 | blocked: 0"), "{text}");
    assert!(text.contains("NOT verified"), "{text}");

    let first = run(&["check", "--proof", SAMPLE, "--json"]);
    assert_eq!(first.status.code(), Some(0), "stderr: {}", stderr(&first));
    let value = json_stdout(&first);
    assert_eq!(value["schema"], "qat-flow-report/1");
    assert_eq!(value["engine"], "qat-flow");
    assert_eq!(value["structural_only"], true);
    assert_eq!(value["ok"], true);
    assert_eq!(value["proof_file"], SAMPLE);
    assert_eq!(value["proof"]["format"], "qat-sijill/1");
    assert_eq!(value["proof"]["records"], 7);
    assert_eq!(value["proof"]["nodes"], 4);
    assert_eq!(value["proof"]["edges"], 3);
    assert_eq!(value["decisions"].as_array().unwrap().len(), 0);
    assert_eq!(value["blame"].as_array().unwrap().len(), 0);
    assert_eq!(value["violations"].as_array().unwrap().len(), 0);
    assert_eq!(
        value["nodes"][0]["effective_taint"]["confidentiality"],
        "INTERNAL"
    );
    assert_eq!(value["nodes"][0]["effective_taint"]["integrity"], "TRUSTED");

    // The same input and options must produce byte-identical JSON.
    let second = run(&["check", "--proof", SAMPLE, "--json"]);
    assert_eq!(second.status.code(), Some(0));
    assert_eq!(stdout(&first), stdout(&second));
}

#[test]
fn check_wargame_is_clean_in_json() {
    let output = run(&["check", "--proof", WARGAME, "--json"]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let value = json_stdout(&output);
    assert_eq!(value["ok"], true);
    assert_eq!(value["proof"]["format"], "qat-sijill/1");
    assert_eq!(value["proof"]["records"], 135);
    assert_eq!(value["proof"]["nodes"], 135);
    assert_eq!(value["proof"]["edges"], 0);
    assert_eq!(value["decisions"].as_array().unwrap().len(), 0);
    assert_eq!(value["violations"].as_array().unwrap().len(), 0);
    assert_eq!(value["nodes"].as_array().unwrap().len(), 135);
    // The first blocked attack is untrusted; the linear parent chain carries
    // integrity taint to the end. No node is SECRET, so no egress block.
    assert_eq!(
        value["nodes"][0]["effective_taint"]["integrity"],
        "UNTRUSTED_EXTERNAL"
    );
    assert_eq!(
        value["nodes"][134]["effective_taint"]["integrity"],
        "UNTRUSTED_EXTERNAL"
    );
}

#[test]
fn blame_fixture_exits_one_with_block_decision_and_blame() {
    let output = run(&["blame", "--proof", FIXTURE, "--json"]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let value = json_stdout(&output);

    assert_eq!(value["schema"], "qat-flow-report/1");
    assert_eq!(value["structural_only"], true);
    assert_eq!(value["ok"], false);
    assert_eq!(value["proof_file"], FIXTURE);

    let decision = &value["decisions"][0];
    assert_eq!(decision["sink_id"], "n5-partner-upload");
    assert_eq!(decision["sink_record"], 6);
    assert_eq!(decision["is_egress"], true);
    assert_eq!(decision["blocked"], true);
    assert_eq!(decision["taint"]["confidentiality"], "SECRET");
    assert_eq!(decision["taint"]["integrity"], "UNTRUSTED_EXTERNAL");
    assert!(decision["rule"]
        .as_str()
        .unwrap()
        .contains("confused-deputy rule"));

    let violation = &value["violations"][0];
    assert_eq!(violation["sink_id"], "n5-partner-upload");
    assert_eq!(violation["sink_record"], 6);
    assert_eq!(violation["taint"]["confidentiality"], "SECRET");
    assert_eq!(violation["taint"]["integrity"], "UNTRUSTED_EXTERNAL");

    let blame = &value["blame"][0];
    assert_eq!(blame["sink_id"], "n5-partner-upload");
    assert_eq!(blame["blocked"], true);
    assert_eq!(blame["total_path_incidences"], "6");
    let entries = blame["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 5);
    let ids: Vec<&str> = entries
        .iter()
        .map(|entry| entry["node_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![
            "n0-secret-store",
            "n1-external-feed",
            "n2-extract-a",
            "n3-extract-b",
            "n4-merge-report"
        ]
    );
    let paths: Vec<&str> = entries
        .iter()
        .map(|entry| entry["path_count"].as_str().unwrap())
        .collect();
    assert_eq!(paths, vec!["2", "1", "1", "1", "1"]);
    let scores: Vec<f64> = entries
        .iter()
        .map(|entry| entry["score"].as_f64().unwrap())
        .collect();
    assert!((scores[0] - 1.0 / 3.0).abs() < 1e-12);
    for score in &scores[1..] {
        assert!((*score - 1.0 / 6.0).abs() < 1e-12);
    }
    assert!((scores.iter().sum::<f64>() - 1.0).abs() < 1e-12);

    // Two runs produce identical JSON and identical exit status.
    let again = run(&["blame", "--proof", FIXTURE, "--json"]);
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(stdout(&output), stdout(&again));
}

#[test]
fn blame_fixture_text_prints_decisions_and_blame_table() {
    let output = run(&["blame", "--proof", FIXTURE]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let text = stdout(&output);

    assert!(text.contains("Taint decisions (egress sinks: 1)"), "{text}");
    assert!(text.contains("VERDICT"), "{text}");
    assert!(text.contains("BLOCK"), "{text}");
    assert!(text.contains("n5-partner-upload"), "{text}");
    assert!(text.contains("SECRET/UNTRUSTED_EXTERNAL"), "{text}");
    assert!(
        text.contains("Causal blame (upstream path shares)"),
        "{text}"
    );
    assert!(text.contains("upstream path incidences: 6"), "{text}");
    assert!(text.contains("33.33%"), "{text}");
    assert!(text.contains("n0-secret-store"), "{text}");
    assert!(text.contains("n4-merge-report"), "{text}");
    assert!(
        text.contains("Result: VIOLATION (1 blocked egress sink(s))"),
        "{text}"
    );
}

#[test]
fn check_fixture_exits_one_with_concise_violation() {
    let output = run(&["check", "--proof", FIXTURE]);
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("qat-flow check: FAIL"), "{text}");
    assert!(text.contains("egress sinks: 1 | blocked: 1"), "{text}");
    assert!(
        text.contains("BLOCK sink n5-partner-upload (record 6)"),
        "{text}"
    );
    assert!(text.contains("SECRET/UNTRUSTED_EXTERNAL"), "{text}");
    assert!(text.contains("qat-flow blame --proof"), "{text}");
}

#[test]
fn input_errors_exit_two_and_emit_json_error_when_requested() {
    let missing = "crates/qat-flow/tests/fixtures/does-not-exist.qat-proof";
    let output = run(&["check", "--proof", missing]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout(&output).is_empty());
    assert!(
        stderr(&output).contains("cannot read proof"),
        "{}",
        stderr(&output)
    );

    let output = run(&["blame", "--proof", missing, "--json"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("cannot read proof"),
        "{}",
        stderr(&output)
    );
    let value = json_stdout(&output);
    assert_eq!(value["schema"], "qat-flow-error/1");
    assert_eq!(value["ok"], false);
    assert_eq!(value["proof_file"], missing);
    assert!(value["error"]
        .as_str()
        .unwrap()
        .contains("cannot read proof"));
}
