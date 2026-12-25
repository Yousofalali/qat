//! Evidence-room export and offline verification.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn qat() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_qat"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(qat()).args(args).output().expect("spawn qat");
    (
        output.status.code().unwrap_or(1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn demo_proof(dir: &Path) -> (PathBuf, String) {
    let proof = dir.join("demo.qat-proof");
    let (code, stdout, stderr) = run(&[
        "demo",
        "--catch-escape",
        "--home",
        &dir.join("home").to_string_lossy(),
        "--proof-out",
        &proof.to_string_lossy(),
    ]);
    assert_eq!(code, 0, "demo failed: {stdout}\n{stderr}");
    let value: Value = serde_json::from_str(&std::fs::read_to_string(&proof).unwrap()).unwrap();
    (
        proof,
        value["ledger_public_key"].as_str().unwrap().to_string(),
    )
}

#[test]
fn kit_verifies_and_a_changed_file_fails_the_checksum() {
    let dir = std::env::temp_dir().join(format!("qat-kit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (proof, key) = demo_proof(&dir);
    let kit = dir.join("kit");
    let wasm = repo_root().join("docs/wasm");
    let (code, stdout, stderr) = run(&[
        "evidence-room",
        "export",
        "--proof",
        &proof.to_string_lossy(),
        "--public-key",
        &key,
        "--wasm-dir",
        &wasm.to_string_lossy(),
        "--out",
        &kit.to_string_lossy(),
    ]);
    assert_eq!(code, 0, "export failed: {stdout}\n{stderr}");
    let html = std::fs::read_to_string(kit.join("verify.html")).unwrap();
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
    assert!(kit
        .join("bin")
        .join(if cfg!(windows) { "qat.exe" } else { "qat" })
        .is_file());
    assert!(kit.join("wasm/qat_verify.wasm").is_file());

    let (code, stdout, stderr) = run(&["evidence-room", "verify", "--kit", &kit.to_string_lossy()]);
    assert_eq!(code, 0, "verify failed: {stdout}\n{stderr}");
    assert!(stdout.contains("PASSED"));

    let readme = kit.join("README.txt");
    let mut text = std::fs::read_to_string(&readme).unwrap();
    text.push_str("changed\n");
    std::fs::write(&readme, text).unwrap();
    let (code, _, stderr) = run(&["evidence-room", "verify", "--kit", &kit.to_string_lossy()]);
    assert_ne!(code, 0, "changed kit must fail");
    assert!(stderr.contains("checksum mismatch"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn export_refuses_a_key_that_did_not_sign_the_proof() {
    let dir = std::env::temp_dir().join(format!("qat-kit-pin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (proof, _) = demo_proof(&dir);
    let kit = dir.join("kit");
    let (code, _, stderr) = run(&[
        "evidence-room",
        "export",
        "--proof",
        &proof.to_string_lossy(),
        "--public-key",
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "--wasm-dir",
        &repo_root().join("docs/wasm").to_string_lossy(),
        "--out",
        &kit.to_string_lossy(),
    ]);
    assert_ne!(code, 0, "wrong pin must fail");
    assert!(stderr.contains("does not match the pinned key"), "{stderr}");
    assert!(!kit.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn export_without_wasm_dir_works_outside_the_repository() {
    let dir = std::env::temp_dir().join(format!("qat-kit-embed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (proof, key) = demo_proof(&dir);
    let kit = dir.join("kit");
    let output = Command::new(qat())
        .current_dir(&dir)
        .args([
            "evidence-room",
            "export",
            "--proof",
            &proof.to_string_lossy(),
            "--public-key",
            &key,
            "--out",
            &kit.to_string_lossy(),
        ])
        .output()
        .expect("spawn qat");
    assert_eq!(
        output.status.code().unwrap_or(1),
        0,
        "export failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let shipped = std::fs::read(repo_root().join("docs/wasm/qat_verify.wasm")).unwrap();
    assert_eq!(
        std::fs::read(kit.join("wasm/qat_verify.wasm")).unwrap(),
        shipped
    );
    let (code, stdout, stderr) = run(&["evidence-room", "verify", "--kit", &kit.to_string_lossy()]);
    assert_eq!(code, 0, "verify failed: {stdout}\n{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explicit_wasm_dir_that_is_missing_fails() {
    let dir = std::env::temp_dir().join(format!("qat-kit-missing-wasm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (proof, key) = demo_proof(&dir);
    let kit = dir.join("kit");
    let (code, _, stderr) = run(&[
        "evidence-room",
        "export",
        "--proof",
        &proof.to_string_lossy(),
        "--public-key",
        &key,
        "--wasm-dir",
        &dir.join("no-wasm").to_string_lossy(),
        "--out",
        &kit.to_string_lossy(),
    ]);
    assert_ne!(code, 0, "missing explicit wasm dir must fail");
    assert!(stderr.contains("wasm verifier not found"), "{stderr}");
    assert!(!kit.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
