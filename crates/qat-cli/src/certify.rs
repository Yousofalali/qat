//! `qat certify` — mechanical checks and a signed, dated report.
//!
//! QAT Verified, as implemented here, is a statement about one implementation
//! or deployment: a pinned proof verified, and the checks named in the report
//! passed, failed, or were not run. It is not a certification of a company and
//! it is not an AIUC-1 certificate.
//!
//! The report names the attestor and whether the attestation is self-attestation
//! or an outside assessment. The tool records that statement. It does not
//! verify that an outside assessor is independent.
//!
//! `qat certify verify` checks the Ed25519 signature offline. Pin the attestor
//! key with `--public-key` when the reader needs identity, not only integrity.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use clap::{Args, Subcommand};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use qat_brain::canonical_json;
use qat_core_lib::ledger::SijillBundle;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const REPORT_FORMAT: &str = "qat-verified-report/1";
const PROGRAMME_VERSION: &str = "0.1.0";

/// `qat certify` subcommands.
#[derive(Debug, Subcommand, Clone)]
pub enum CertifyCommands {
    /// Run the mechanical checks and write a signed report.
    Issue(CertifyIssueArgs),
    /// Verify a signed report offline.
    Verify(CertifyVerifyArgs),
}

#[derive(Debug, Args, Clone)]
pub struct CertifyIssueArgs {
    /// Proof to verify. Required.
    #[arg(long, value_name = "FILE")]
    pub proof: PathBuf,
    /// Ledger public key that must have signed the proof (64 hex characters).
    #[arg(long, value_name = "HEX")]
    pub public_key: String,
    /// `self` or `third-party`.
    #[arg(long, value_name = "KIND")]
    pub attestation: String,
    /// Name of the person or organisation that attests the report.
    #[arg(long, value_name = "NAME")]
    pub attestor: String,
    /// Implementation or deployment the report is about.
    #[arg(long, value_name = "NAME")]
    pub subject: String,
    /// Repository root that contains `standards/conformance/conformance.py`.
    #[arg(long, value_name = "DIR")]
    pub repo: Option<PathBuf>,
    /// Wargame iterations used as the benchmark check.
    #[arg(long, default_value_t = 16)]
    pub wargame_iterations: u32,
    /// Directory for the certify signing key (default: QAT_HOME or ~/.qat).
    #[arg(long, value_name = "DIR", env = "QAT_HOME")]
    pub home: Option<PathBuf>,
    /// Write the signed report here.
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
}

#[derive(Debug, Args, Clone)]
pub struct CertifyVerifyArgs {
    /// Signed report written by `qat certify issue`.
    #[arg(long, value_name = "FILE")]
    pub report: PathBuf,
    /// Pin the attestor Ed25519 public key (64 hex characters).
    #[arg(long, value_name = "HEX")]
    pub public_key: Option<String>,
    /// Emit JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckResult {
    id: String,
    status: String,
    detail: String,
}

fn default_home() -> PathBuf {
    if let Ok(home) = std::env::var("QAT_HOME") {
        if !home.is_empty() {
            return PathBuf::from(home);
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".qat")
}

fn normalize_hex_key(value: &str, flag: &str) -> Result<String> {
    let key = value.trim().to_ascii_lowercase();
    if key.len() != 64 || !key.chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("{flag} must be 64 hexadecimal characters");
    }
    Ok(key)
}

fn load_or_create_certify_key(home: &Path) -> Result<SigningKey> {
    let path = home.join("keys").join("certify.ed25519");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        restrict_key_permissions(&path)?;
        let bytes = hex::decode(raw.trim())
            .with_context(|| format!("certify key {} is not valid hex", path.display()))?;
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("certify key {} must be 32 bytes", path.display()))?;
        return Ok(SigningKey::from_bytes(&seed));
    }
    let seed: [u8; 32] = rand::random();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    write_private_key(&path, &format!("{}\n", hex::encode(seed)))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn write_private_key(path: &Path, contents: &str) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("writing certify key {}", path.display()))?;
    file.write_all(contents.as_bytes())
        .and_then(|_| file.sync_all())
        .with_context(|| format!("writing certify key {}", path.display()))?;
    Ok(())
}

fn restrict_key_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(path)
            .with_context(|| format!("reading certify key {}", path.display()))?
            .permissions();
        if permissions.mode() & 0o077 != 0 {
            permissions.set_mode(0o600);
            std::fs::set_permissions(path, permissions)
                .with_context(|| format!("restricting certify key {}", path.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn attestation_statement(kind: &str, attestor: &str) -> Result<(String, String)> {
    match kind {
        "self" => Ok((
            "self".to_string(),
            format!(
                "Self-attestation: {attestor} states that they operate the assessed implementation or deployment. This is not an outside assessment."
            ),
        )),
        "third-party" => Ok((
            "third-party".to_string(),
            format!(
                "Outside assessment: {attestor} states that they are not the operator of the assessed implementation or deployment. This tool records that statement. It does not verify the attestor's independence."
            ),
        )),
        other => bail!("--attestation must be self or third-party, not {other:?}"),
    }
}

fn check_proof(proof: &Path, public_key: &str) -> CheckResult {
    let raw = match std::fs::read_to_string(proof) {
        Ok(raw) => raw,
        Err(error) => {
            return CheckResult {
                id: "proof-pinned-verify".to_string(),
                status: "fail".to_string(),
                detail: format!("cannot read proof: {error}"),
            };
        }
    };
    match SijillBundle::verify_json(&raw) {
        Ok(bundle) => match bundle.verify_with_public_key(public_key) {
            Ok(()) => CheckResult {
                id: "proof-pinned-verify".to_string(),
                status: "pass".to_string(),
                detail: format!(
                    "proof verified offline against pinned ledger key {public_key}; format {}; {} record(s)",
                    bundle.format,
                    bundle.snapshot.records.len()
                ),
            },
            Err(error) => CheckResult {
                id: "proof-pinned-verify".to_string(),
                status: "fail".to_string(),
                detail: format!("pinned verification failed: {error}"),
            },
        },
        Err(error) => CheckResult {
            id: "proof-pinned-verify".to_string(),
            status: "fail".to_string(),
            detail: format!("proof verification failed: {error}"),
        },
    }
}

fn check_format(proof: &Path) -> CheckResult {
    let raw = std::fs::read_to_string(proof).unwrap_or_default();
    match SijillBundle::from_json(&raw) {
        Ok(bundle) if bundle.format == "qat-sijill/1" => CheckResult {
            id: "required-configuration".to_string(),
            status: "pass".to_string(),
            detail: "proof format is qat-sijill/1".to_string(),
        },
        Ok(bundle) => CheckResult {
            id: "required-configuration".to_string(),
            status: "fail".to_string(),
            detail: format!("proof format is {}, expected qat-sijill/1", bundle.format),
        },
        Err(error) => CheckResult {
            id: "required-configuration".to_string(),
            status: "fail".to_string(),
            detail: format!("proof could not be parsed: {error}"),
        },
    }
}

fn run_with_timeout(mut command: Command, timeout: Duration) -> Result<(i32, String)> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().context("spawning check")?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().context("waiting for check")? {
            let mut stdout = String::new();
            let mut stderr = String::new();
            if let Some(mut out) = child.stdout.take() {
                use std::io::Read;
                let _ = out.read_to_string(&mut stdout);
            }
            if let Some(mut err) = child.stderr.take() {
                use std::io::Read;
                let _ = err.read_to_string(&mut stderr);
            }
            let code = status.code().unwrap_or(1);
            let text = if stdout.trim().is_empty() {
                stderr
            } else {
                stdout
            };
            return Ok((code, text));
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            bail!("check timed out after {}s", timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn check_conformance(repo: Option<&Path>) -> CheckResult {
    let Some(repo) = repo else {
        return CheckResult {
            id: "conformance-suite".to_string(),
            status: "not_run".to_string(),
            detail: "no --repo was given, so the conformance suite was not run".to_string(),
        };
    };
    let script = repo.join("standards/conformance/conformance.py");
    if !script.is_file() {
        return CheckResult {
            id: "conformance-suite".to_string(),
            status: "fail".to_string(),
            detail: format!("conformance runner not found at {}", script.display()),
        };
    }
    let python = if cfg!(windows) { "python" } else { "python3" };
    let out = std::env::temp_dir().join(format!(
        "qat-certify-conformance-{}.json",
        std::process::id()
    ));
    let mut command = Command::new(python);
    command
        .arg(&script)
        .arg("--out")
        .arg(&out)
        .current_dir(repo);
    match run_with_timeout(command, Duration::from_secs(180)) {
        Ok((0, text)) => CheckResult {
            id: "conformance-suite".to_string(),
            status: "pass".to_string(),
            detail: conformance_detail(&out, &text, "conformance suite exited 0"),
        },
        Ok((code, text)) => CheckResult {
            id: "conformance-suite".to_string(),
            status: "fail".to_string(),
            detail: format!(
                "conformance suite exited {code}: {}",
                conformance_detail(&out, &text, "")
            ),
        },
        Err(error) => CheckResult {
            id: "conformance-suite".to_string(),
            status: "fail".to_string(),
            detail: error.to_string(),
        },
    }
}

fn check_wargame(home: &Path, iterations: u32) -> CheckResult {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            return CheckResult {
                id: "benchmark-wargame".to_string(),
                status: "fail".to_string(),
                detail: format!("cannot locate qat binary: {error}"),
            };
        }
    };
    let run_home = home.join("certify-wargame");
    if let Err(error) = std::fs::create_dir_all(&run_home) {
        return CheckResult {
            id: "benchmark-wargame".to_string(),
            status: "fail".to_string(),
            detail: format!("cannot create {}: {error}", run_home.display()),
        };
    }
    let proof_out = run_home.join("wargame.qat-proof");
    let mut command = Command::new(exe);
    command.args([
        "wargame",
        "--iterations",
        &iterations.to_string(),
        "--seed",
        "1",
        "--home",
        &run_home.to_string_lossy(),
        "--proof-out",
        &proof_out.to_string_lossy(),
    ]);
    match run_with_timeout(command, Duration::from_secs(180)) {
        Ok((0, text)) => CheckResult {
            id: "benchmark-wargame".to_string(),
            status: "pass".to_string(),
            detail: format!(
                "qat wargame --iterations {iterations} --seed 1 exited 0. {}",
                first_line(&text, "")
            ),
        },
        Ok((code, text)) => CheckResult {
            id: "benchmark-wargame".to_string(),
            status: "fail".to_string(),
            detail: format!("qat wargame exited {code}: {}", first_line(&text, "")),
        },
        Err(error) => CheckResult {
            id: "benchmark-wargame".to_string(),
            status: "fail".to_string(),
            detail: error.to_string(),
        },
    }
}

fn conformance_detail(report: &Path, text: &str, fallback: &str) -> String {
    if let Ok(raw) = std::fs::read_to_string(report) {
        if let Ok(value) = serde_json::from_str::<Value>(&raw) {
            let status = value
                .pointer("/summary/status")
                .and_then(Value::as_str)
                .unwrap_or("");
            let error = value
                .pointer("/summary/error")
                .and_then(Value::as_str)
                .unwrap_or("");
            let passed = value.pointer("/summary/passed").and_then(Value::as_u64);
            let cases = value.pointer("/summary/cases").and_then(Value::as_u64);
            if !status.is_empty() {
                return format!(
                    "summary status {status}; passed {}/{}; {error}",
                    passed.unwrap_or(0),
                    cases.unwrap_or(0)
                )
                .chars()
                .take(300)
                .collect();
            }
        }
    }
    first_line(text, fallback)
}

fn first_line(text: &str, fallback: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(fallback)
        .chars()
        .take(240)
        .collect()
}

fn overall_status(checks: &[CheckResult]) -> &'static str {
    if checks.iter().any(|check| check.status == "fail") {
        "fail"
    } else if checks.iter().any(|check| check.status != "pass") {
        "incomplete"
    } else {
        "pass"
    }
}

fn sign_report(payload: &Value, signing: &SigningKey) -> Result<Value> {
    let canonical = canonical_json(payload);
    let signature = signing.sign(canonical.as_bytes());
    let public = hex::encode(signing.verifying_key().to_bytes());
    Ok(json!({
        "format": REPORT_FORMAT,
        "payload": payload,
        "payload_blake3": blake3::hash(canonical.as_bytes()).to_hex().to_string(),
        "attestor_public_key": public,
        "signature": hex::encode(signature.to_bytes()),
    }))
}

/// Verify a signed report. Returns the payload on success.
pub fn verify_report(report: &Value, pinned: Option<&str>) -> Result<Value> {
    let format = report.get("format").and_then(Value::as_str).unwrap_or("");
    if format != REPORT_FORMAT {
        bail!("unsupported report format {format:?}; expected {REPORT_FORMAT}");
    }
    let payload = report
        .get("payload")
        .cloned()
        .ok_or_else(|| anyhow!("report has no payload"))?;
    let public = report
        .get("attestor_public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("report has no attestor_public_key"))?;
    let public = normalize_hex_key(public, "attestor_public_key")?;
    if let Some(expected) = pinned {
        let expected = normalize_hex_key(expected, "--public-key")?;
        if expected != public {
            bail!("report attestor key {public} does not match the pinned key");
        }
    }
    let signature_hex = report
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("report has no signature"))?;
    let key_bytes = hex::decode(&public).context("attestor public key is not hex")?;
    let key_array: [u8; 32] = key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("attestor public key must be 32 bytes"))?;
    let verifying = VerifyingKey::from_bytes(&key_array)
        .map_err(|error| anyhow!("attestor public key is not a valid Ed25519 point: {error}"))?;
    let signature_bytes = hex::decode(signature_hex).context("signature is not hex")?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| anyhow!("signature must be 64 bytes: {error}"))?;
    let canonical = canonical_json(&payload);
    verifying
        .verify_strict(canonical.as_bytes(), &signature)
        .map_err(|error| anyhow!("report signature does not verify: {error}"))?;
    let expected_hash = blake3::hash(canonical.as_bytes()).to_hex().to_string();
    let recorded = report
        .get("payload_blake3")
        .and_then(Value::as_str)
        .unwrap_or("");
    if recorded != expected_hash {
        bail!("payload_blake3 does not match the signed payload");
    }
    Ok(payload)
}

/// Run `qat certify`.
pub fn run_certify(command: &CertifyCommands) -> Result<()> {
    match command {
        CertifyCommands::Issue(args) => run_issue(args),
        CertifyCommands::Verify(args) => run_verify(args),
    }
}

fn run_issue(args: &CertifyIssueArgs) -> Result<()> {
    let public_key = normalize_hex_key(&args.public_key, "--public-key")?;
    if args.attestor.trim().is_empty() || args.subject.trim().is_empty() {
        bail!("--attestor and --subject must be non-empty");
    }
    let (kind, statement) = attestation_statement(&args.attestation, args.attestor.trim())?;
    let home = args.home.clone().unwrap_or_else(default_home);
    let checks = vec![
        check_proof(&args.proof, &public_key),
        check_format(&args.proof),
        check_conformance(args.repo.as_deref()),
        check_wargame(&home, args.wargame_iterations),
    ];
    let overall = overall_status(&checks);
    let issued_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let (proof_blake3, proof_bundle_hash, proof_head) = proof_binding(&args.proof);
    let payload = json!({
        "programme": "QAT Verified",
        "programme_version": PROGRAMME_VERSION,
        "programme_document": "strategy/CERTIFICATION_PROGRAM.md",
        "issued_at": issued_at,
        "attestation_kind": kind,
        "attestation_statement": statement,
        "attestor": args.attestor.trim(),
        "subject": args.subject.trim(),
        "proof_path": args.proof.display().to_string(),
        "proof_blake3": proof_blake3,
        "proof_bundle_hash": proof_bundle_hash,
        "proof_head": proof_head,
        "ledger_public_key": public_key,
        "checks": checks,
        "overall": overall,
        "limits": [
            "QAT Verified is conformance of one implementation or deployment to the proof format and the mechanical checks named in this report.",
            "It is not a certification of a company, not an AIUC-1 certificate, and not a finding of legal compliance.",
            "A passing report does not prove that recorded actions happened, that the policy is adequate, or that the attestor is independent.",
            "Without a pinned attestor key, a later reader can check integrity of this file and not the identity of the signer."
        ]
    });
    let signing = load_or_create_certify_key(&home)?;
    let report = sign_report(&payload, &signing)?;
    if let Some(parent) = args.out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&args.out, serde_json::to_vec_pretty(&report)?)
        .with_context(|| format!("writing {}", args.out.display()))?;
    println!(
        "certify: {} overall={} attestation={} attestor={}",
        args.out.display(),
        overall,
        kind,
        args.attestor.trim()
    );
    if overall != "pass" {
        std::process::exit(if overall == "fail" { 1 } else { 2 });
    }
    Ok(())
}

fn proof_binding(proof: &Path) -> (String, String, String) {
    let Ok(bytes) = std::fs::read(proof) else {
        return (String::new(), String::new(), String::new());
    };
    let file_hash = blake3::hash(&bytes).to_hex().to_string();
    let Ok(raw) = std::str::from_utf8(&bytes) else {
        return (file_hash, String::new(), String::new());
    };
    match SijillBundle::from_json(raw) {
        Ok(bundle) => (file_hash, bundle.bundle_hash, bundle.snapshot.head),
        Err(_) => (file_hash, String::new(), String::new()),
    }
}

fn run_verify(args: &CertifyVerifyArgs) -> Result<()> {
    let raw = std::fs::read_to_string(&args.report)
        .with_context(|| format!("reading {}", args.report.display()))?;
    let report: Value = serde_json::from_str(&raw).context("report is not JSON")?;
    let payload = verify_report(&report, args.public_key.as_deref())?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "certify verify: PASSED · {} · {} · overall {}",
            payload
                .get("attestation_kind")
                .and_then(Value::as_str)
                .unwrap_or(""),
            payload
                .get("attestor")
                .and_then(Value::as_str)
                .unwrap_or(""),
            payload.get("overall").and_then(Value::as_str).unwrap_or("")
        );
        if args.public_key.is_none() {
            println!(
                "trust: signature matches the attestor key embedded in the report; pin --public-key to bind identity"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(kind: &str) -> Value {
        json!({
            "programme": "QAT Verified",
            "attestation_kind": kind,
            "attestor": "Example Attestor",
            "overall": "incomplete",
            "checks": []
        })
    }

    #[test]
    fn signed_report_verifies_and_tamper_fails() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let report = sign_report(&sample_payload("self"), &signing).unwrap();
        let payload = verify_report(&report, None).unwrap();
        assert_eq!(payload["attestation_kind"], "self");
        let mut tampered = report.clone();
        tampered["payload"]["attestation_kind"] = json!("third-party");
        let error = verify_report(&tampered, None).expect_err("tamper");
        assert!(error.to_string().contains("signature does not verify"));
    }

    #[test]
    fn pinned_attestor_key_mismatch_fails() {
        let signing = SigningKey::from_bytes(&[3u8; 32]);
        let report = sign_report(&sample_payload("third-party"), &signing).unwrap();
        let error = verify_report(
            &report,
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        )
        .expect_err("pin");
        assert!(error.to_string().contains("does not match the pinned key"));
    }

    #[test]
    fn self_and_third_party_statements_differ() {
        let (_, self_text) = attestation_statement("self", "Operator").unwrap();
        let (_, third_text) = attestation_statement("third-party", "Assessor").unwrap();
        assert!(self_text.contains("Self-attestation"));
        assert!(self_text.contains("not an outside assessment"));
        assert!(third_text.contains("Outside assessment"));
        assert!(third_text.contains("does not verify"));
        assert!(attestation_statement("company", "X").is_err());
    }

    #[test]
    fn missing_conformance_repo_is_incomplete_not_pass() {
        let checks = vec![
            CheckResult {
                id: "proof-pinned-verify".into(),
                status: "pass".into(),
                detail: "ok".into(),
            },
            check_conformance(None),
        ];
        assert_eq!(overall_status(&checks), "incomplete");
    }
}
