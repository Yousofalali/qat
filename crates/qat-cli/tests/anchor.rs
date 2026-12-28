use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::tempdir;

fn qat_bin() -> &'static str {
    env!("CARGO_BIN_EXE_qat")
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn run_qat(args: &[&str]) -> Output {
    Command::new(qat_bin())
        .current_dir(workspace_root())
        .args(args)
        .output()
        .expect("run qat")
}

fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON: {error}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn assert_success(output: &Output, label: &str) {
    assert!(
        output.status.success(),
        "{label} failed with {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_failure(output: &Output, label: &str) {
    assert!(
        !output.status.success(),
        "{label} unexpectedly succeeded\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn digest_file(dir: &Path, count: usize) -> PathBuf {
    let digests: Vec<String> = (0..count)
        .map(|index| {
            let digest = Sha256::digest(format!("cli-anchor-{index}").as_bytes());
            hex::encode(digest)
        })
        .collect();
    let path = dir.join("digests.json");
    fs::write(
        &path,
        serde_json::to_vec_pretty(&serde_json::json!({ "digests": digests })).unwrap(),
    )
    .unwrap();
    path
}

#[test]
fn anchor_cli_checkpoint_include_consistency_and_negative_pins() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let digests = digest_file(dir, 5);
    let checkpoint = dir.join("checkpoint.json");
    let inclusion = dir.join("inclusion.json");
    let consistency = dir.join("consistency.json");
    let request = dir.join("request.der");
    let digests_str = digests.to_str().unwrap();
    let checkpoint_str = checkpoint.to_str().unwrap();
    let inclusion_str = inclusion.to_str().unwrap();
    let consistency_str = consistency.to_str().unwrap();
    let request_str = request.to_str().unwrap();

    let cp = run_qat(&[
        "anchor",
        "checkpoint",
        "--input",
        digests_str,
        "--out",
        checkpoint_str,
    ]);
    assert_success(&cp, "anchor checkpoint");
    let cp_json = stdout_json(&cp);
    assert_eq!(cp_json["command"], "anchor checkpoint");
    assert_eq!(cp_json["tree_size"], 5);
    assert_eq!(cp_json["source"], "digest-list/1");

    let include = run_qat(&[
        "anchor",
        "include",
        "--input",
        digests_str,
        "--index",
        "3",
        "--checkpoint",
        checkpoint_str,
        "--out",
        inclusion_str,
    ]);
    assert_success(&include, "anchor include");
    let include_json = stdout_json(&include);
    assert_eq!(include_json["leaf_index"], 3);
    assert_eq!(include_json["tree_size"], 5);
    assert_eq!(include_json["audit_path_len"], 3);

    let verify = run_qat(&[
        "anchor",
        "verify-inclusion",
        "--proof",
        inclusion_str,
        "--checkpoint",
        checkpoint_str,
    ]);
    assert_success(&verify, "anchor verify-inclusion");
    assert_eq!(stdout_json(&verify)["valid"], true);

    // Wrong explicit root pin.
    let wrong_root = "00".repeat(32);
    let bad_root = run_qat(&[
        "anchor",
        "verify-inclusion",
        "--proof",
        inclusion_str,
        "--root",
        wrong_root.as_str(),
    ]);
    assert_failure(&bad_root, "verify-inclusion with wrong root pin");
    assert_eq!(stdout_json(&bad_root)["valid"], false);

    // Wrong explicit tree-size pin.
    let bad_size = run_qat(&[
        "anchor",
        "verify-inclusion",
        "--proof",
        inclusion_str,
        "--tree-size",
        "4",
    ]);
    assert_failure(&bad_size, "verify-inclusion with wrong tree-size pin");
    assert!(stdout_json(&bad_size)["error"]
        .as_str()
        .unwrap()
        .contains("pinned tree size"));

    // Tampered leaf digest must be rejected against the checkpoint.
    let original: Value = serde_json::from_slice(&fs::read(&inclusion).unwrap()).unwrap();
    let mut tampered = original.clone();
    tampered["leaf_digest"] = Value::String("11".repeat(32));
    let tampered_path = dir.join("inclusion-bad-leaf.json");
    fs::write(
        &tampered_path,
        serde_json::to_vec_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let bad_leaf = run_qat(&[
        "anchor",
        "verify-inclusion",
        "--proof",
        tampered_path.to_str().unwrap(),
        "--checkpoint",
        checkpoint_str,
    ]);
    assert_failure(&bad_leaf, "verify-inclusion with tampered leaf");
    assert_eq!(stdout_json(&bad_leaf)["valid"], false);

    // Wrong checkpoint root must be rejected even if checkpoint_sha256 matches
    // the modified checkpoint (the proof's root no longer matches).
    let checkpoint_value: Value = serde_json::from_slice(&fs::read(&checkpoint).unwrap()).unwrap();
    let mut wrong_checkpoint = checkpoint_value.clone();
    wrong_checkpoint["root"] = Value::String("22".repeat(32));
    let wrong_checkpoint_path = dir.join("checkpoint-wrong-root.json");
    fs::write(
        &wrong_checkpoint_path,
        serde_json::to_vec_pretty(&wrong_checkpoint).unwrap(),
    )
    .unwrap();
    let bad_checkpoint = run_qat(&[
        "anchor",
        "verify-inclusion",
        "--proof",
        inclusion_str,
        "--checkpoint",
        wrong_checkpoint_path.to_str().unwrap(),
    ]);
    assert_failure(
        &bad_checkpoint,
        "verify-inclusion with wrong checkpoint root",
    );

    // Consistency proof from size 2 to 5 and a tampered-root rejection.
    let consistency_build = run_qat(&[
        "anchor",
        "consistency",
        "--input",
        digests_str,
        "--old-size",
        "2",
        "--checkpoint",
        checkpoint_str,
        "--out",
        consistency_str,
    ]);
    assert_success(&consistency_build, "anchor consistency");
    let consistency_json = stdout_json(&consistency_build);
    assert_eq!(consistency_json["old_tree_size"], 2);
    assert_eq!(consistency_json["new_tree_size"], 5);
    assert_eq!(consistency_json["proof_len"], 2);

    let consistency_verify = run_qat(&[
        "anchor",
        "verify-consistency",
        "--proof",
        consistency_str,
        "--new-checkpoint",
        checkpoint_str,
    ]);
    assert_success(&consistency_verify, "anchor verify-consistency");
    assert_eq!(stdout_json(&consistency_verify)["valid"], true);

    let mut bad_consistency =
        serde_json::from_slice::<Value>(&fs::read(&consistency).unwrap()).unwrap();
    bad_consistency["new_root"] = Value::String("33".repeat(32));
    let bad_consistency_path = dir.join("consistency-bad-root.json");
    fs::write(
        &bad_consistency_path,
        serde_json::to_vec_pretty(&bad_consistency).unwrap(),
    )
    .unwrap();
    let bad_consistency_verify = run_qat(&[
        "anchor",
        "verify-consistency",
        "--proof",
        bad_consistency_path.to_str().unwrap(),
    ]);
    assert_failure(
        &bad_consistency_verify,
        "verify-consistency with tampered new root",
    );
    assert_eq!(stdout_json(&bad_consistency_verify)["valid"], false);

    // Build an offline RFC 3161 TimeStampReq and verify the command fails
    // closed when handed a non-timestamp artifact.
    let req = run_qat(&[
        "anchor",
        "request",
        "--input",
        checkpoint_str,
        "--nonce",
        "42",
        "--policy",
        "1.2.3.4.5",
        "--cert-req",
        "--out",
        request_str,
    ]);
    assert_success(&req, "anchor request");
    let req_json = stdout_json(&req);
    assert_eq!(req_json["hash_algorithm"], "sha256");
    assert_eq!(req_json["nonce"], "42");
    assert_eq!(req_json["policy_oid"], "1.2.3.4.5");
    assert_eq!(req_json["cert_req"], true);
    let der = fs::read(&request).unwrap();
    assert_eq!(der[0], 0x30);
    // TimeStampReq includes the DER OID 1.2.3.4.5 (06 04 2a 03 04 05).
    assert!(der
        .windows(6)
        .any(|window| window == [0x06, 0x04, 0x2a, 0x03, 0x04, 0x05]));

    let inspect_request = run_qat(&["anchor", "inspect", "--token", request_str]);
    assert_failure(&inspect_request, "inspect must reject TimeStampReq");

    let verify_request = run_qat(&[
        "anchor",
        "verify-timestamp",
        "--token",
        request_str,
        "--tsa-root",
        checkpoint_str,
        "--checkpoint",
        checkpoint_str,
    ]);
    assert_failure(
        &verify_request,
        "verify-timestamp must reject a TimeStampReq",
    );
}

#[test]
fn anchor_cli_accepts_signed_sijill_proof_as_digest_source() {
    let temp = tempdir().unwrap();
    let checkpoint = temp.path().join("checkpoint.json");
    let proof_path = workspace_root().join("examples/aegis-demo/allowed.qat-proof");
    let build = run_qat(&[
        "anchor",
        "checkpoint",
        "--input",
        proof_path.to_str().unwrap(),
        "--out",
        checkpoint.to_str().unwrap(),
    ]);
    assert_success(&build, "anchor checkpoint from Sijill proof");
    let summary = stdout_json(&build);
    assert_eq!(summary["tree_size"], 4);
    assert_eq!(summary["source"], "qat-sijill/1");
    assert_eq!(
        summary["digests_sha256"],
        "1287d025ef6214d93ea8e9739f9b093c20d2affb9ba0372d521d2567392af70b"
    );
    let saved: Value = serde_json::from_slice(&fs::read(&checkpoint).unwrap()).unwrap();
    assert_eq!(saved["format"], "qat-anchor-checkpoint/1");
    assert_eq!(saved["scheme"], "rfc6962-sha256");
    assert_eq!(saved["tree_size"], 4);

    // A one-hex-character tamper of the Sijill proof must fail before a
    // checkpoint is emitted.
    let raw = fs::read_to_string(&proof_path).unwrap();
    let tampered = raw.replacen("533117f079c85acc", "433117f079c85acc", 1);
    assert_ne!(tampered, raw);
    let tampered_proof = temp.path().join("tampered.qat-proof");
    fs::write(&tampered_proof, tampered).unwrap();
    let refused = run_qat(&[
        "anchor",
        "checkpoint",
        "--input",
        tampered_proof.to_str().unwrap(),
    ]);
    assert_failure(&refused, "anchor checkpoint from tampered Sijill proof");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("Sijill proof failed verification"));
}
