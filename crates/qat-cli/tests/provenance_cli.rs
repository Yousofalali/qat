//! End-to-end tests for `qat provenance` against the real `qat` binary:
//! keygen, sign, verify, inspect, determinism, tamper detection, wrong key,
//! extra/missing files, symlink refusal and capability drift.
//!
//! All keys and manifests live in temp directories; nothing is committed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::tempdir;

const CREATED_AT: &str = "2026-01-02T03:04:05Z";

struct Run {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

impl Run {
    fn ok(&self, label: &str) {
        assert!(
            self.status.success(),
            "{label} failed with {}\nstdout:\n{}\nstderr:\n{}",
            self.status,
            self.stdout,
            self.stderr
        );
    }

    fn failed(&self, label: &str) {
        assert!(
            !self.status.success(),
            "{label} unexpectedly succeeded\nstdout:\n{}\nstderr:\n{}",
            self.stdout,
            self.stderr
        );
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|error| {
            panic!(
                "stdout is not JSON: {error}\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

fn qat(args: &[&str]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_qat"))
        .args(args)
        .output()
        .expect("run qat");
    Run {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn qat_paths(args: &[&str], paths: &[(&str, &Path)]) -> Run {
    let mut command = Command::new(env!("CARGO_BIN_EXE_qat"));
    command.args(args);
    for (flag, path) in paths {
        command.arg(flag).arg(path);
    }
    let output = command.output().expect("run qat");
    Run {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn write(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, content).expect("write fixture");
}

fn plugin_fixture(root: &Path) {
    write(
        root,
        ".claude-plugin/plugin.json",
        r#"{
  "name": "cli-demo",
  "version": "1.2.3",
  "mcpServers": {
    "local": {"type": "stdio", "command": "node", "args": ["server.js"], "env": {"PLUGIN_TOKEN": "do-not-leak"}}
  }
}"#,
    );
    write(
        root,
        "hooks/hooks.json",
        r#"{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "bash hooks/check.sh"}]}]}}"#,
    );
    write(root, "hooks/check.sh", "#!/bin/sh\necho ok\n");
    write(root, "skills/review/SKILL.md", "# Review skill\n");
    write(root, "commands/review.md", "Review the change.\n");
    write(root, "bin/tool.sh", "#!/bin/sh\necho tool\n");
    write(root, "README.md", "cli demo plugin\n");
    write(root, ".git/config", "[core]\n");
    write(root, "__pycache__/cache.pyc", "cache");
}

struct Setup {
    _dir: tempfile::TempDir,
    root: PathBuf,
    keys: PathBuf,
    signing_key: PathBuf,
    public_key: PathBuf,
    manifest: PathBuf,
}

fn setup() -> Setup {
    let dir = tempdir().expect("tempdir");
    let base = dir.path().to_path_buf();
    let root = base.join("plugin");
    let keys = base.join("keys");
    let manifest = base.join("plugin.manifest.json");
    fs::create_dir_all(&root).expect("plugin dir");
    plugin_fixture(&root);
    let run = qat_paths(&["provenance", "keygen", "--json"], &[("--out", &keys)]);
    run.ok("keygen");
    Setup {
        _dir: dir,
        root,
        signing_key: keys.join("provenance.key"),
        public_key: keys.join("provenance.pub"),
        keys,
        manifest,
    }
}

fn sign(setup: &Setup, out: &Path) -> Run {
    let mut command = Command::new(env!("CARGO_BIN_EXE_qat"));
    command
        .args(["provenance", "sign"])
        .arg(&setup.root)
        .arg("--key")
        .arg(&setup.signing_key)
        .arg("--out")
        .arg(out)
        .args(["--created-at", CREATED_AT, "--json"]);
    let output = command.output().expect("run qat sign");
    Run {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn verify(setup: &Setup, manifest: &Path, public_key: &Path) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_qat"))
        .args(["provenance", "verify"])
        .arg(&setup.root)
        .arg("--manifest")
        .arg(manifest)
        .arg("--public-key")
        .arg(public_key)
        .arg("--json")
        .output()
        .expect("run qat verify");
    Run {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn keygen(dir: &Path) -> Run {
    qat_paths(&["provenance", "keygen", "--json"], &[("--out", dir)])
}

#[test]
fn cli_keygen_sign_verify_inspect_json() {
    let setup = setup();

    // keygen outputs metadata but never secret material.
    let second_keygen = keygen(&setup.keys);
    second_keygen.failed("second keygen into same dir must refuse to overwrite");
    let private_text = fs::read_to_string(&setup.signing_key).expect("private key file");
    let public_text = fs::read_to_string(&setup.public_key).expect("public key file");
    assert!(private_text.contains("qat-provenance-key/1"));
    assert!(public_text.contains("qat-provenance-pubkey/1"));
    let private_json: Value = serde_json::from_str(&private_text).expect("private json");
    assert_eq!(private_json["algorithm"], "ed25519");
    assert_eq!(
        private_json["public_key"].as_str().expect("public").len(),
        64
    );
    assert_eq!(private_json["key_id"].as_str().expect("key id").len(), 64);
    let secret = private_json["secret_key"]
        .as_str()
        .expect("secret")
        .to_string();

    let sign_run = sign(&setup, &setup.manifest);
    sign_run.ok("sign");
    let sign_json = sign_run.json();
    assert_eq!(sign_json["ok"], true);
    assert_eq!(sign_json["schema"], "qat-provenance/1");
    assert_eq!(sign_json["name"], "cli-demo");
    assert_eq!(sign_json["version"], "1.2.3");
    assert_eq!(sign_json["created_at"], CREATED_AT);
    assert_eq!(sign_json["file_count"], 7);
    assert_eq!(sign_json["publisher"]["key_id"], private_json["key_id"]);
    assert_eq!(sign_json["signature"]["algorithm"], "ed25519");
    assert_eq!(sign_json["capabilities"]["plugin"]["name"], "cli-demo");
    assert_eq!(
        sign_json["capabilities"]["commands"],
        serde_json::json!(["commands/review.md"])
    );
    assert_eq!(
        sign_json["capabilities"]["executables"],
        serde_json::json!(["bin/tool.sh"])
    );
    assert_eq!(
        sign_json["capabilities"]["skills"][0]["path"],
        "skills/review/SKILL.md"
    );
    assert_eq!(
        sign_json["capabilities"]["mcp_servers"][0]["command"],
        "node"
    );

    // The manifest is written to disk, contains no private key material or env values.
    let manifest_text = fs::read_to_string(&setup.manifest).expect("manifest file");
    assert!(
        !manifest_text.contains(&secret),
        "manifest leaked the private seed"
    );
    assert!(
        !manifest_text.contains("do-not-leak"),
        "manifest leaked an env value"
    );
    assert!(
        !manifest_text.contains(".git/"),
        "excluded .git files must not appear"
    );
    assert!(
        !manifest_text.contains("__pycache__"),
        "excluded cache files must not appear"
    );
    assert!(
        !sign_run.stdout.contains(&secret),
        "keygen/sign output leaked the private seed"
    );

    // verify against the pinned key.
    let verify_run = verify(&setup, &setup.manifest, &setup.public_key);
    verify_run.ok("verify");
    let verify_json = verify_run.json();
    assert_eq!(verify_json["ok"], true);
    assert_eq!(verify_json["verified"], true);
    assert_eq!(verify_json["schema"], "qat-provenance/1");
    assert_eq!(verify_json["name"], "cli-demo");
    assert_eq!(verify_json["file_count"], 7);
    assert_eq!(verify_json["publisher_key_id"], private_json["key_id"]);
    assert_eq!(verify_json["signature"], "valid_under_pinned_key");
    assert_eq!(
        verify_json["capabilities"]["mcp_servers"][0]["args"],
        serde_json::json!(["server.js"])
    );

    // inspect --json reports structure and that verification was NOT performed.
    let inspect_run = qat(&[
        "provenance",
        "inspect",
        "--json",
        &setup.manifest.to_string_lossy(),
    ]);
    inspect_run.ok("inspect");
    let inspect_json = inspect_run.json();
    assert_eq!(inspect_json["verified"], false);
    assert!(inspect_json["verification"]
        .as_str()
        .expect("verification note")
        .contains("not performed"));
    assert_eq!(inspect_json["name"], "cli-demo");
    assert_eq!(inspect_json["file_count"], 7);
    assert_eq!(inspect_json["root_sha256"], sign_json["root_sha256"]);
    assert_eq!(inspect_json["capabilities"]["plugin"]["name"], "cli-demo");

    // Determinism: re-signing the same tree with the same created_at is byte-identical.
    let second = setup._dir.path().join("plugin.manifest.second.json");
    sign(&setup, &second).ok("second sign");
    assert_eq!(
        manifest_text,
        fs::read_to_string(&second).expect("second manifest"),
        "same tree/key/created_at must produce identical manifest bytes"
    );

    // A different pinned key is refused.
    let other_keys = setup._dir.path().join("other-keys");
    keygen(&other_keys).ok("other keygen");
    let wrong = verify(&setup, &setup.manifest, &other_keys.join("provenance.pub"));
    wrong.failed("wrong pinned key");
    assert!(
        wrong.stderr.contains("pinned public key"),
        "stderr: {}",
        wrong.stderr
    );
}

#[test]
fn cli_sign_refuses_manifest_inside_signed_tree() {
    let setup = setup();
    let inside = setup.root.join("manifest.json");
    let run = sign(&setup, &inside);
    run.failed("manifest inside tree");
    assert!(
        run.stderr.contains("inside the signed directory"),
        "stderr: {}",
        run.stderr
    );
    assert!(!inside.exists(), "refused manifest must not be written");
}

#[test]
fn cli_tampered_file_manifest_and_signature_are_rejected() {
    let setup = setup();
    sign(&setup, &setup.manifest).ok("sign");
    verify(&setup, &setup.manifest, &setup.public_key).ok("baseline verify");
    let original_manifest = fs::read_to_string(&setup.manifest).expect("manifest");

    // Tamper a file on disk.
    write(&setup.root, "README.md", "tampered\n");
    let run = verify(&setup, &setup.manifest, &setup.public_key);
    run.failed("tampered file");
    assert!(
        run.stderr.contains("file content mismatch for README.md"),
        "stderr: {}",
        run.stderr
    );
    write(&setup.root, "README.md", "cli demo plugin\n");
    verify(&setup, &setup.manifest, &setup.public_key).ok("restored file");

    // Tamper the manifest name without re-signing.
    let tampered_manifest = setup._dir.path().join("tampered-name.json");
    let mut value: Value = serde_json::from_str(&original_manifest).expect("json");
    value["name"] = Value::String("renamed".to_string());
    fs::write(
        &tampered_manifest,
        serde_json::to_string_pretty(&value).expect("json"),
    )
    .expect("write");
    let run = verify(&setup, &tampered_manifest, &setup.public_key);
    run.failed("tampered manifest name");
    assert!(run.stderr.contains("signature"), "stderr: {}", run.stderr);

    // Tamper the signature.
    let tampered_signature = setup._dir.path().join("tampered-signature.json");
    let mut value: Value = serde_json::from_str(&original_manifest).expect("json");
    let mut signature = value["signature"]["signature"]
        .as_str()
        .expect("signature")
        .to_string();
    let first = signature.remove(0);
    signature.insert(0, if first == '0' { '1' } else { '0' });
    value["signature"]["signature"] = Value::String(signature);
    fs::write(
        &tampered_signature,
        serde_json::to_string_pretty(&value).expect("json"),
    )
    .expect("write");
    let run = verify(&setup, &tampered_signature, &setup.public_key);
    run.failed("tampered signature");
    assert!(run.stderr.contains("signature"), "stderr: {}", run.stderr);

    // Tamper root_sha256: structurally invalid before any signature check.
    let tampered_root = setup._dir.path().join("tampered-root.json");
    let mut value: Value = serde_json::from_str(&original_manifest).expect("json");
    value["root_sha256"] = Value::String("00".repeat(32));
    fs::write(
        &tampered_root,
        serde_json::to_string_pretty(&value).expect("json"),
    )
    .expect("write");
    let run = verify(&setup, &tampered_root, &setup.public_key);
    run.failed("tampered root");
    assert!(
        run.stderr.contains("invalid manifest"),
        "stderr: {}",
        run.stderr
    );

    // A modified manifest with a path escape is refused by inspect as well.
    let escape = setup._dir.path().join("escape.json");
    let mut value: Value = serde_json::from_str(&original_manifest).expect("json");
    value["files"][0]["path"] = Value::String("../outside.txt".to_string());
    fs::write(&escape, serde_json::to_string_pretty(&value).expect("json")).expect("write");
    let run = qat(&["provenance", "inspect", &escape.to_string_lossy()]);
    run.failed("inspect path escape");
    assert!(
        run.stderr.contains("invalid manifest"),
        "stderr: {}",
        run.stderr
    );
}

#[test]
fn cli_extra_and_missing_files_are_rejected() {
    let setup = setup();
    sign(&setup, &setup.manifest).ok("sign");

    fs::write(setup.root.join("extra.txt"), "extra").expect("write extra");
    let run = verify(&setup, &setup.manifest, &setup.public_key);
    run.failed("extra file");
    assert!(
        run.stderr.contains("unexpected [extra.txt]"),
        "stderr: {}",
        run.stderr
    );
    fs::remove_file(setup.root.join("extra.txt")).expect("remove extra");

    fs::remove_file(setup.root.join("bin/tool.sh")).expect("remove file");
    let run = verify(&setup, &setup.manifest, &setup.public_key);
    run.failed("missing file");
    assert!(
        run.stderr.contains("missing [bin/tool.sh]"),
        "stderr: {}",
        run.stderr
    );
}

#[test]
fn cli_capability_drift_fails_even_when_re_signed() {
    let setup = setup();
    sign(&setup, &setup.manifest).ok("sign");
    let manifest_text = fs::read_to_string(&setup.manifest).expect("manifest");
    let mut value: Value = serde_json::from_str(&manifest_text).expect("json");
    value["capabilities"]["executables"] = serde_json::json!([]);
    let mut drifted =
        qat_provenance::Manifest::from_json(&value.to_string()).expect("parse manifest");
    let key = qat_provenance::ProvenanceKey::load_private(&setup.signing_key).expect("load key");
    drifted
        .sign(&key)
        .expect("re-sign tampered capability declaration");
    let drifted_path = setup._dir.path().join("drifted.json");
    fs::write(&drifted_path, drifted.to_pretty_json().expect("pretty")).expect("write");

    // The signature is valid under the pinned key, yet verify fails closed on drift.
    let run = verify(&setup, &drifted_path, &setup.public_key);
    run.failed("capability drift");
    assert!(
        run.stderr.contains("capability drift"),
        "stderr: {}",
        run.stderr
    );
    assert!(run.stderr.contains("executables"), "stderr: {}", run.stderr);

    // The untouched manifest still verifies.
    verify(&setup, &setup.manifest, &setup.public_key).ok("original verify");
}

#[test]
fn cli_symlink_inside_tree_is_refused() {
    let setup = setup();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(setup.root.join("README.md"), setup.root.join("link.md"))
            .expect("symlink");
        let run = sign(&setup, &setup.manifest);
        run.failed("symlink sign");
        assert!(
            run.stderr.contains("symlink refused"),
            "stderr: {}",
            run.stderr
        );
        assert!(run.stderr.contains("link.md"), "stderr: {}", run.stderr);
        assert!(
            !setup.manifest.exists(),
            "refused tree must not produce a manifest"
        );
    }

    #[cfg(windows)]
    {
        use std::process::Command as StdCommand;
        let link = setup.root.join("linked-skills");
        let status = StdCommand::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(setup.root.join("skills"))
            .status();
        if status.map(|status| status.success()).unwrap_or(false) {
            let run = sign(&setup, &setup.manifest);
            run.failed("junction sign");
            assert!(
                run.stderr.contains("symlink refused"),
                "stderr: {}",
                run.stderr
            );
            assert!(
                run.stderr.contains("linked-skills"),
                "stderr: {}",
                run.stderr
            );
            let _ = fs::remove_dir(&link);
        } else {
            eprintln!("skipping Windows symlink CLI check: mklink /J unavailable");
        }
    }
}

#[test]
fn cli_verify_requires_pinned_public_key_flag() {
    let setup = setup();
    sign(&setup, &setup.manifest).ok("sign");
    let run = qat(&[
        "provenance",
        "verify",
        &setup.root.to_string_lossy(),
        "--manifest",
        &setup.manifest.to_string_lossy(),
    ]);
    run.failed("verify without pinned key");
    assert!(
        run.stderr.contains("--public-key"),
        "stderr: {}",
        run.stderr
    );
}
