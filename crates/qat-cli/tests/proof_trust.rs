//! Pinned verification is the only full pass.
//!
//! An attacker who generates their own Ed25519 key can mint a self-consistent
//! `.qat-proof` of a fabricated history. Unpinned verify must not report that
//! as `ok`. Pinning the victim ledger key must reject it.

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

struct Run {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

fn qat(args: &[&str], home: &Path) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_qat"))
        .args(args)
        .env("QAT_HOME", home)
        .output()
        .expect("spawn qat");
    Run {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn json(run: &Run) -> Value {
    serde_json::from_str(&run.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON ({error})\nstdout:\n{}\nstderr:\n{}",
            run.stdout, run.stderr
        )
    })
}

fn home_public_key(home: &Path) -> String {
    let raw = fs::read_to_string(home.join("keys").join("ledger.ed25519")).expect("ledger key");
    let value: Value = serde_json::from_str(&raw).expect("ledger key JSON");
    value["public_key"]
        .as_str()
        .expect("public_key")
        .to_string()
}

fn export_proof(home: &Path, proof: &Path, label: &str) {
    let append = qat(
        &[
            "ledger",
            "append",
            "--kind",
            "host",
            "--label",
            label,
            "--evidence",
            "observed",
            "--json",
        ],
        home,
    );
    assert!(
        append.status.success(),
        "append failed\nstdout:\n{}\nstderr:\n{}",
        append.stdout,
        append.stderr
    );
    let export = qat(
        &["replay", "--proof", proof.to_str().expect("proof path")],
        home,
    );
    assert!(
        export.status.success(),
        "export failed\nstdout:\n{}\nstderr:\n{}",
        export.stdout,
        export.stderr
    );
    assert!(proof.is_file(), "proof was not written");
}

#[test]
fn attacker_generated_key_cannot_mint_a_full_pass() {
    let dir = tempfile::tempdir().expect("tempdir");
    let victim_home = dir.path().join("victim");
    let attacker_home = dir.path().join("attacker");
    fs::create_dir_all(&victim_home).unwrap();
    fs::create_dir_all(&attacker_home).unwrap();
    let victim_proof = dir.path().join("victim.qat-proof");
    let attacker_proof = dir.path().join("attacker.qat-proof");
    export_proof(&victim_home, &victim_proof, "victim-host");
    export_proof(&attacker_home, &attacker_proof, "fabricated-host");

    let victim_key = home_public_key(&victim_home);
    let attacker_key = home_public_key(&attacker_home);
    assert_ne!(victim_key, attacker_key);

    let unpinned = qat(
        &["proof", "verify", attacker_proof.to_str().unwrap()],
        &victim_home,
    );
    assert_eq!(
        unpinned.status.code(),
        Some(2),
        "unpinned attacker proof must not be a full pass\nstdout:\n{}\nstderr:\n{}",
        unpinned.stdout,
        unpinned.stderr
    );
    let unpinned_report = json(&unpinned);
    assert_eq!(unpinned_report["ok"], false);
    assert_eq!(unpinned_report["self_consistent"], true);
    assert_eq!(unpinned_report["identity_verified"], false);
    assert_eq!(unpinned_report["trust"], "unpinned");
    assert_eq!(unpinned_report["ledger_public_key"], attacker_key);

    let pinned_victim = qat(
        &[
            "proof",
            "verify",
            attacker_proof.to_str().unwrap(),
            "--public-key",
            &victim_key,
        ],
        &victim_home,
    );
    assert_eq!(pinned_victim.status.code(), Some(1));
    let rejected = json(&pinned_victim);
    assert_eq!(rejected["ok"], false);
    assert_eq!(rejected["identity_verified"], false);

    let pinned_attacker = qat(
        &[
            "proof",
            "verify",
            attacker_proof.to_str().unwrap(),
            "--public-key",
            &attacker_key,
        ],
        &victim_home,
    );
    assert!(
        pinned_attacker.status.success(),
        "pinning the attacker key is an identity check against that key\nstdout:\n{}\nstderr:\n{}",
        pinned_attacker.stdout,
        pinned_attacker.stderr
    );
    let accepted = json(&pinned_attacker);
    assert_eq!(accepted["ok"], true);
    assert_eq!(accepted["trust"], "pinned");

    let victim_ok = qat(
        &[
            "proof",
            "verify",
            victim_proof.to_str().unwrap(),
            "--public-key",
            &victim_key,
        ],
        &victim_home,
    );
    assert!(victim_ok.status.success());
    assert_eq!(json(&victim_ok)["ok"], true);

    let dossier_unpinned = qat(
        &[
            "dossier",
            "--proof",
            attacker_proof.to_str().unwrap(),
            "--out",
            dir.path().join("nope.html").to_str().unwrap(),
        ],
        &victim_home,
    );
    assert!(
        !dossier_unpinned.status.success(),
        "dossier without a pin must fail"
    );

    let dossier_wrong = qat(
        &[
            "dossier",
            "--proof",
            attacker_proof.to_str().unwrap(),
            "--public-key",
            &victim_key,
            "--out",
            dir.path().join("wrong.html").to_str().unwrap(),
        ],
        &victim_home,
    );
    assert!(!dossier_wrong.status.success());
    assert!(!dir.path().join("wrong.html").exists());
}

#[test]
fn escrow_refuses_an_attacker_proof_even_with_the_old_embedded_key_flag() {
    let dir = tempfile::tempdir().expect("tempdir");
    let victim_home = dir.path().join("victim");
    let attacker_home = dir.path().join("attacker");
    fs::create_dir_all(&victim_home).unwrap();
    fs::create_dir_all(&attacker_home).unwrap();
    let attacker_proof = dir.path().join("attacker.qat-proof");
    export_proof(
        &victim_home,
        &dir.path().join("victim.qat-proof"),
        "victim-host",
    );
    export_proof(&attacker_home, &attacker_proof, "fabricated-host");
    let victim_key = home_public_key(&victim_home);

    let payload = dir.path().join("payload.bin");
    fs::write(&payload, b"dummy").unwrap();
    let escrow = dir.path().join("escrow.json");
    let lock = qat(
        &[
            "escrow",
            "lock",
            "--kind",
            "token",
            "--payload-file",
            payload.to_str().unwrap(),
            "--policy",
            r#"{"min_observed_receipts":1}"#,
            "--out",
            escrow.to_str().unwrap(),
            "--json",
        ],
        &victim_home,
    );
    assert!(
        lock.status.success(),
        "lock failed\nstdout:\n{}\nstderr:\n{}",
        lock.stdout,
        lock.stderr
    );

    let embedded = qat(
        &[
            "escrow",
            "check",
            "--escrow",
            escrow.to_str().unwrap(),
            "--proof",
            attacker_proof.to_str().unwrap(),
            "--allow-embedded-key",
            "--allow-unbound-proof",
            "--json",
        ],
        &victim_home,
    );
    assert!(!embedded.status.success());
    assert!(
        embedded.stderr.contains("refuses --allow-embedded-key"),
        "stderr:\n{}",
        embedded.stderr
    );

    let pinned = qat(
        &[
            "escrow",
            "check",
            "--escrow",
            escrow.to_str().unwrap(),
            "--proof",
            attacker_proof.to_str().unwrap(),
            "--public-key",
            &victim_key,
            "--allow-unbound-proof",
            "--json",
        ],
        &victim_home,
    );
    assert!(!pinned.status.success());
    let report = json(&pinned);
    assert_eq!(report["ok"], false);
    assert_eq!(report["state"], "locked");
}
