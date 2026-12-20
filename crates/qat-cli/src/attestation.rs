//! Honest TPM / hardware-attestation reporting for `qat doctor`.
//!
//! `qat doctor` reports only what it can actually observe on this host:
//!
//! * whether a TPM is reported present/ready by Windows' own tools
//!   (`tpmtool getdeviceinformation`, with PowerShell `Get-Tpm` as a fallback,
//!   each under a short timeout);
//! * whether the Windows CNG platform key-storage provider is registered and
//!   whether user-scope DPAPI completes a throwaway protect/unprotect round
//!   trip;
//! * and the fact that QAT's ledger signing key is a **software** Ed25519 key
//!   stored in a plain JSON file under the QAT home.
//!
//! It never performs or claims hardware attestation: no TPM quote is requested,
//! no attestation statement is verified, and the signing key is not bound to
//! hardware. Probe output parsing is pure and unit-tested with mocked strings.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// Timeout for each host probe. Doctor must stay fast even if a tool hangs.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Label reported for the ledger signing key: software Ed25519, never implied
/// to be hardware-bound.
pub const SIGNING_KEY_LABEL: &str = "software-ed25519 (not hardware-bound)";

/// Human-readable statement of what the hardware-attestation section means.
pub const ATTESTATION_NOT_PERFORMED: &str = "qat doctor probes TPM presence/readiness only. It does not request a TPM quote, verify a remote-attestation statement, or attest that the signing key is hardware-bound.";

const GET_TPM_SCRIPT: &str =
    "Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated,TpmOwned | Format-List";

const KEY_STORE_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
try {
  $names = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Providers' | ForEach-Object { $_.PSChildName }
  if ($names -contains 'Microsoft Platform Crypto Provider') { 'cng-platform=registered' } else { 'cng-platform=absent' }
  if ($names -contains 'Microsoft Software Key Storage Provider') { 'cng-software=registered' } else { 'cng-software=absent' }
} catch { 'cng-platform=unknown'; 'cng-software=unknown' }
try {
  Add-Type -AssemblyName System.Security
  $probe = 'qat-doctor-dpapi-probe'
  $bytes = [Text.Encoding]::UTF8.GetBytes($probe)
  $sealed = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
  $opened = [Security.Cryptography.ProtectedData]::Unprotect($sealed, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
  if ([Text.Encoding]::UTF8.GetString($opened) -eq $probe) { 'dpapi=available' } else { 'dpapi=roundtrip-mismatch' }
} catch { 'dpapi=unavailable' }
"#;

/// Outcome of one bounded command probe. Deliberately decoupled from process
/// APIs so TPM output parsing can be unit-tested with mocked strings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub spawn_error: Option<String>,
}

impl ProbeResult {
    /// A probe that ran to completion with `exit_code`.
    pub fn completed(exit_code: i32, stdout: impl Into<String>, stderr: impl Into<String>) -> Self {
        Self {
            exit_code: Some(exit_code),
            stdout: stdout.into(),
            stderr: stderr.into(),
            timed_out: false,
            spawn_error: None,
        }
    }

    /// A probe that exceeded its timeout and was killed.
    pub fn timed_out() -> Self {
        Self {
            timed_out: true,
            ..Self::default()
        }
    }

    /// A probe whose executable could not be started.
    pub fn spawn_failed(error: impl Into<String>) -> Self {
        Self {
            spawn_error: Some(error.into()),
            ..Self::default()
        }
    }

    /// Stdout and stderr joined for parsing (tools disagree about which stream
    /// carries diagnostics such as "Administrator privilege is required").
    pub fn combined(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

/// Spawn `program args...`, read stdout/stderr concurrently, and wait at most
/// `timeout` before killing the child. Never blocks on an orphaned grandchild
/// that keeps the pipes open.
pub fn run_probe(program: &str, args: &[&str], timeout: Duration) -> ProbeResult {
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => return ProbeResult::spawn_failed(error.to_string()),
    };

    let (tx, rx) = mpsc::channel::<(u8, Vec<u8>)>();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_tx = tx.clone();
    let _stdout_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(pipe) = stdout_pipe.as_mut() {
            let _ = pipe.read_to_end(&mut buffer);
        }
        let _ = stdout_tx.send((0u8, buffer));
    });
    let _stderr_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(pipe) = stderr_pipe.as_mut() {
            let _ = pipe.read_to_end(&mut buffer);
        }
        let _ = tx.send((1u8, buffer));
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let mut exit_code = None;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return ProbeResult::spawn_failed(error.to_string());
            }
        }
    }

    // Collect pipe output, bounded so an orphaned grandchild holding the pipe
    // cannot keep doctor waiting.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let collect_until = Instant::now() + Duration::from_millis(300);
    let mut received = 0;
    while received < 2 {
        let remaining = collect_until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok((0, buffer)) => {
                stdout = buffer;
                received += 1;
            }
            Ok((_, buffer)) => {
                stderr = buffer;
                received += 1;
            }
            Err(_) => break,
        }
    }

    ProbeResult {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        timed_out,
        spawn_error: None,
    }
}

/// TPM state reported by the probe. Only `Ready` means the host reports a TPM
/// that is usable; none of these states is an attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmState {
    Ready,
    Present,
    Absent,
    Unknown,
}

impl TpmState {
    pub fn as_str(self) -> &'static str {
        match self {
            TpmState::Ready => "ready",
            TpmState::Present => "present",
            TpmState::Absent => "absent",
            TpmState::Unknown => "unknown",
        }
    }
}

/// Facts parsed from `tpmtool getdeviceinformation` and/or `Get-Tpm` output.
/// Absent fields stay `None`; a parser never guesses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TpmFacts {
    pub present: Option<bool>,
    pub tpm_ready: Option<bool>,
    pub enabled: Option<bool>,
    pub activated: Option<bool>,
    pub initialized: Option<bool>,
    pub ready_for_storage: Option<bool>,
    pub ready_for_attestation: Option<bool>,
    pub capable_for_attestation: Option<bool>,
    pub vulnerable_firmware: Option<bool>,
    pub version: Option<String>,
    pub spec_version: Option<String>,
    pub manufacturer: Option<String>,
    /// Number of recognized key/value lines, used to tell "parsed output" from
    /// "tool printed something we do not understand".
    pub recognized_fields: usize,
}

impl TpmFacts {
    /// True when no recognized TPM field was found.
    pub fn is_empty(&self) -> bool {
        self.recognized_fields == 0
    }

    fn merge_missing_from(&mut self, other: &TpmFacts) {
        fn fill<T: Clone>(slot: &mut Option<T>, value: &Option<T>) {
            if slot.is_none() {
                *slot = value.clone();
            }
        }
        fill(&mut self.present, &other.present);
        fill(&mut self.tpm_ready, &other.tpm_ready);
        fill(&mut self.enabled, &other.enabled);
        fill(&mut self.activated, &other.activated);
        fill(&mut self.initialized, &other.initialized);
        fill(&mut self.ready_for_storage, &other.ready_for_storage);
        fill(
            &mut self.ready_for_attestation,
            &other.ready_for_attestation,
        );
        fill(
            &mut self.capable_for_attestation,
            &other.capable_for_attestation,
        );
        fill(&mut self.vulnerable_firmware, &other.vulnerable_firmware);
        fill(&mut self.version, &other.version);
        fill(&mut self.spec_version, &other.spec_version);
        fill(&mut self.manufacturer, &other.manufacturer);
        self.recognized_fields += other.recognized_fields;
    }

    /// `Some(true)` when the output carries a positive readiness signal,
    /// `Some(false)` only when a readiness field explicitly said false and
    /// nothing said true, otherwise `None`.
    pub fn ready_signal(&self) -> Option<bool> {
        let positives = [
            self.tpm_ready,
            self.initialized,
            self.ready_for_storage,
            self.ready_for_attestation,
        ];
        if positives.iter().any(|value| *value == Some(true)) {
            return Some(true);
        }
        if self.enabled == Some(true) && self.activated == Some(true) {
            return Some(true);
        }
        if positives.iter().any(|value| *value == Some(false))
            || self.enabled == Some(false)
            || self.activated == Some(false)
        {
            return Some(false);
        }
        None
    }
}

fn parse_bool(text: &str) -> Option<bool> {
    match text.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" => Some(true),
        "false" | "no" | "0" | "off" => Some(false),
        _ => None,
    }
}

/// Parse TPM facts from `tpmtool getdeviceinformation` or `Get-Tpm` output.
///
/// Both tools use `Key: Value` lines (tpmtool prefixes some hosts' lines with
/// `-`). Keys are normalized to lowercase ASCII alphanumerics so
/// `TpmPresent`, `TPM Present` and `-TPM Present` all mean the same thing.
pub fn parse_tpm_facts(output: &str) -> TpmFacts {
    let mut facts = TpmFacts::default();
    for raw_line in output.lines() {
        let line = raw_line
            .trim()
            .trim_start_matches(['-', '*', '\u{2022}', ' ', '\t']);
        if line.is_empty() {
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once(':') else {
            continue;
        };
        let key: String = raw_key
            .chars()
            .filter(|character| character.is_ascii_alphanumeric())
            .map(|character| character.to_ascii_lowercase())
            .collect();
        let value = raw_value.trim();
        if value.is_empty() {
            continue;
        }
        let mut recognized = true;
        match key.as_str() {
            "tpmpresent" => facts.present = parse_bool(value),
            "tpmready" => facts.tpm_ready = parse_bool(value),
            "tpmenabled" => facts.enabled = parse_bool(value),
            "tpmactivated" => facts.activated = parse_bool(value),
            "isinitialized" => facts.initialized = parse_bool(value),
            "readyforstorage" => facts.ready_for_storage = parse_bool(value),
            "readyforattestation" => facts.ready_for_attestation = parse_bool(value),
            "iscapableforattestation" | "capableforattestation" => {
                facts.capable_for_attestation = parse_bool(value)
            }
            "tpmhasvulnerablefirmware" => facts.vulnerable_firmware = parse_bool(value),
            "tpmversion" => facts.version = Some(value.to_string()),
            "tpmspecversion" => facts.spec_version = Some(value.to_string()),
            "tpmmanufacturerid"
            | "tpmmanufacturerfullname"
            | "tpmmanufacturer"
            | "manufactureridtxt" => {
                if facts.manufacturer.is_none() {
                    facts.manufacturer = Some(value.to_string());
                }
            }
            _ => recognized = false,
        }
        if recognized {
            facts.recognized_fields += 1;
        }
    }
    facts
}

/// One TPM probe source, recorded in the report for auditability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmSource {
    pub tool: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub error: Option<String>,
    pub parsed_fields: usize,
}

impl TpmSource {
    fn to_json(&self) -> Value {
        json!({
            "tool": self.tool,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "error": self.error,
            "parsed_fields": self.parsed_fields,
        })
    }
}

/// Result of classifying mocked or real probe output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmAssessment {
    pub state: TpmState,
    pub present: Option<bool>,
    pub ready: Option<bool>,
    pub detector: String,
    pub detail: String,
    pub raw_presence: Option<String>,
    pub sources: Vec<TpmSource>,
}

fn presence_lines(output: &str) -> String {
    let interesting = [
        "tpmpresent",
        "tpmready",
        "tpmversion",
        "tpmspecversion",
        "tpmmanufacturerid",
        "tpmmanufacturerfullname",
        "ispresent",
        "isinitialized",
        "readyforstorage",
        "readyforattestation",
        "iscapableforattestation",
        "tpmenabled",
        "tpmactivated",
    ];
    let mut kept = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line
            .trim()
            .trim_start_matches(['-', '*', '\u{2022}', ' ', '\t']);
        let Some((raw_key, _)) = line.split_once(':') else {
            continue;
        };
        let key: String = raw_key
            .chars()
            .filter(|character| character.is_ascii_alphanumeric())
            .map(|character| character.to_ascii_lowercase())
            .collect();
        if interesting.contains(&key.as_str()) {
            kept.push(line.to_string());
        }
    }
    if kept.is_empty() {
        kept = output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .take(6)
            .map(ToOwned::to_owned)
            .collect();
    }
    let mut joined = kept.join(" | ");
    if joined.chars().count() > 500 {
        joined = joined.chars().take(500).collect::<String>() + "...";
    }
    joined
}

/// Classify TPM state from `tpmtool getdeviceinformation` and, optionally,
/// `Get-Tpm` output. Pure: no processes are spawned here.
///
/// The output is only trusted as far as it goes: a positive readiness field is
/// required for `ready`; `present` means present but not confirmed ready;
/// missing/unparseable/timed-out probes yield `unknown`.
pub fn assess_tpm(tpmtool: Option<&ProbeResult>, get_tpm: Option<&ProbeResult>) -> TpmAssessment {
    let mut facts = TpmFacts::default();
    let mut detector = String::from("none");
    let mut raw_presence = None;
    let mut sources = Vec::new();

    let probes = [
        ("tpmtool getdeviceinformation", tpmtool),
        ("Get-Tpm (PowerShell)", get_tpm),
    ];
    for (name, probe) in probes {
        let Some(probe) = probe else {
            continue;
        };
        if probe.timed_out {
            sources.push(TpmSource {
                tool: name.to_string(),
                exit_code: probe.exit_code,
                timed_out: true,
                error: Some("timed out".to_string()),
                parsed_fields: 0,
            });
            continue;
        }
        if let Some(error) = &probe.spawn_error {
            sources.push(TpmSource {
                tool: name.to_string(),
                exit_code: None,
                timed_out: false,
                error: Some(error.clone()),
                parsed_fields: 0,
            });
            continue;
        }
        let combined = probe.combined();
        let parsed = parse_tpm_facts(&combined);
        let admin_required = name.starts_with("Get-Tpm")
            && combined
                .to_ascii_lowercase()
                .contains("administrator privilege is required");
        sources.push(TpmSource {
            tool: name.to_string(),
            exit_code: probe.exit_code,
            timed_out: false,
            error: if admin_required {
                Some("requires administrator privilege".to_string())
            } else {
                None
            },
            parsed_fields: parsed.recognized_fields,
        });
        if parsed.is_empty() || admin_required {
            continue;
        }
        if detector == "none" {
            detector = name.to_string();
            raw_presence = Some(presence_lines(&combined));
        }
        facts.merge_missing_from(&parsed);
    }

    let ready = facts.ready_signal();
    let lower = sources
        .iter()
        .map(|source| source.error.clone().unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let state = match facts.present {
        Some(false) => TpmState::Absent,
        Some(true) => match ready {
            Some(true) => TpmState::Ready,
            _ => TpmState::Present,
        },
        None => match ready {
            Some(true) => TpmState::Ready,
            _ => {
                let combined = [tpmtool, get_tpm]
                    .into_iter()
                    .flatten()
                    .map(ProbeResult::combined)
                    .collect::<Vec<_>>()
                    .join("\n")
                    .to_ascii_lowercase();
                if combined.contains("no tpm")
                    || combined.contains("tpm is not present")
                    || combined.contains("tpm not present")
                {
                    TpmState::Absent
                } else {
                    TpmState::Unknown
                }
            }
        },
    };

    let detail = match state {
        TpmState::Ready => format!(
            "{detector} reports a TPM that is present and ready (raw presence above); this is a presence/readiness probe, not an attestation"
        ),
        TpmState::Present => format!(
            "{detector} reports a TPM present but no ready signal was found in its output; no attestation was performed"
        ),
        TpmState::Absent if detector != "none" => {
            format!("{detector} reports no TPM present")
        }
        TpmState::Absent => "the probe output reports no TPM present".to_string(),
        TpmState::Unknown => {
            if tpmtool.is_none() && get_tpm.is_none() {
                "no TPM probe was run on this platform; TPM state was not observed".to_string()
            } else if sources.iter().all(|source| source.timed_out) {
                "every TPM probe timed out; TPM state was not observed".to_string()
            } else if lower.contains("administrator privilege") {
                "Get-Tpm requires administrator privilege; no TPM state was observed"
                    .to_string()
            } else {
                "no usable TPM probe result (tool missing, failed, timed out, or output not understood); TPM state was not observed".to_string()
            }
        }
    };

    TpmAssessment {
        state,
        present: facts.present,
        ready,
        detector,
        detail,
        raw_presence,
        sources,
    }
}

/// Parsed Windows key-store probe (CNG provider registration + DPAPI round
/// trip). These are host capabilities only: neither is hardware attestation,
/// and neither is used by the QAT ledger signing key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsKeyStore {
    pub cng_platform_provider_registered: Option<bool>,
    pub cng_software_provider_registered: Option<bool>,
    pub dpapi: Option<String>,
}

/// Parse the `key=value` lines emitted by the key-store probe script.
pub fn parse_windows_key_store(output: &str) -> WindowsKeyStore {
    let mut store = WindowsKeyStore::default();
    for line in output.lines() {
        let Some((key, value)) = line.trim().split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "cng-platform" => {
                store.cng_platform_provider_registered = match value {
                    "registered" => Some(true),
                    "absent" => Some(false),
                    _ => None,
                }
            }
            "cng-software" => {
                store.cng_software_provider_registered = match value {
                    "registered" => Some(true),
                    "absent" => Some(false),
                    _ => None,
                }
            }
            "dpapi" => {
                store.dpapi = Some(match value {
                    "available" | "unavailable" | "roundtrip-mismatch" => value.to_string(),
                    _ => "unknown".to_string(),
                })
            }
            _ => {}
        }
    }
    store
}

fn key_store_json(probe: Option<&ProbeResult>) -> Value {
    let mut parsed = WindowsKeyStore::default();
    let mut probed = false;
    let mut error: Option<String> = None;
    let mut note = "CNG provider registration and a DPAPI round-trip are Windows host capabilities; neither is hardware attestation and neither is used by the QAT ledger signing key.";
    if let Some(probe) = probe {
        if probe.timed_out {
            error = Some("timed out".to_string());
            probed = true;
        } else if let Some(spawn_error) = &probe.spawn_error {
            error = Some(spawn_error.clone());
            probed = true;
        } else {
            probed = true;
            parsed = parse_windows_key_store(&probe.combined());
        }
    } else {
        note = "not probed on this platform; CNG/DPAPI checks are Windows-only";
    }
    json!({
        "probed": probed,
        "cng_platform_provider_registered": parsed.cng_platform_provider_registered,
        "cng_platform_provider_name": "Microsoft Platform Crypto Provider",
        "cng_software_provider_registered": parsed.cng_software_provider_registered,
        "dpapi": parsed.dpapi,
        "error": error,
        "note": note,
    })
}

/// Build the honest attestation report from already-collected probe results.
/// Pure (apart from `SystemTime` for the timestamp) so tests can pass mocked
/// command output.
pub fn build_attestation_report(
    tpmtool: Option<&ProbeResult>,
    get_tpm: Option<&ProbeResult>,
    key_store: Option<&ProbeResult>,
    signing_key_path: Option<&str>,
) -> Value {
    let assessment = assess_tpm(tpmtool, get_tpm);
    let signing_key_detail = match signing_key_path {
        Some(path) => format!(
            "qat-ledger signs with a software Ed25519 key loaded from the plain JSON file {path} under the QAT home. The key is not created in, wrapped by, or bound to a TPM, CNG key handle, or DPAPI blob."
        ),
        None => "qat-ledger signs with a software Ed25519 key loaded from a plain JSON key file under the QAT home (or an ephemeral in-memory key). The key is not created in, wrapped by, or bound to a TPM, CNG key handle, or DPAPI blob.".to_string(),
    };
    json!({
        "tpm": {
            "state": assessment.state.as_str(),
            "present": assessment.present,
            "ready": assessment.ready,
            "detector": assessment.detector,
            "detail": assessment.detail,
            "raw_presence": assessment.raw_presence,
            "sources": assessment.sources.iter().map(TpmSource::to_json).collect::<Vec<_>>(),
        },
        "signing_key": {
            "label": SIGNING_KEY_LABEL,
            "kind": "software-ed25519",
            "algorithm": "ed25519",
            "key_store": "file",
            "hardware_bound": false,
            "key_path": signing_key_path,
            "detail": signing_key_detail,
        },
        "hardware_attestation": {
            "performed": false,
            "status": "not_performed",
            "detail": ATTESTATION_NOT_PERFORMED,
        },
        "windows_key_store": key_store_json(key_store),
    })
}

/// Probe this host and build the attestation report. Runs at most three short
/// bounded commands on Windows; on other platforms probes nothing and reports
/// `unknown` rather than guessing.
pub fn collect_attestation(signing_key_path: Option<&Path>) -> Value {
    let signing_key_path = signing_key_path.map(|path| path.display().to_string());
    if !cfg!(windows) {
        return build_attestation_report(None, None, None, signing_key_path.as_deref());
    }
    let tpmtool = run_probe("tpmtool", &["getdeviceinformation"], PROBE_TIMEOUT);
    let mut get_tpm = None;
    let first = assess_tpm(Some(&tpmtool), None);
    if matches!(first.state, TpmState::Unknown | TpmState::Present) {
        get_tpm = Some(run_probe(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", GET_TPM_SCRIPT],
            PROBE_TIMEOUT,
        ));
    }
    let key_store = run_probe(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            KEY_STORE_SCRIPT,
        ],
        PROBE_TIMEOUT,
    );
    build_attestation_report(
        Some(&tpmtool),
        get_tpm.as_ref(),
        Some(&key_store),
        signing_key_path.as_deref(),
    )
}

/// Render the HARDWARE section lines describing TPM and attestation state.
/// Used by `render_doctor`; kept public so tests can assert the wording.
pub fn render_attestation_lines(attestation: &Value) -> Vec<String> {
    let tpm = &attestation["tpm"];
    let state = tpm["state"].as_str().unwrap_or("unknown");
    let mut lines = Vec::new();
    lines.push(format!("  TPM:          {}", state));
    if let Some(raw) = tpm["raw_presence"].as_str() {
        if !raw.is_empty() {
            lines.push(format!("  TPM raw:      {raw}"));
        }
    }
    lines.push(format!(
        "  attestation:  NOT PERFORMED - {}",
        attestation["hardware_attestation"]["detail"]
            .as_str()
            .unwrap_or(ATTESTATION_NOT_PERFORMED)
    ));
    lines.push(format!(
        "  signing key:  {}",
        attestation["signing_key"]["label"]
            .as_str()
            .unwrap_or(SIGNING_KEY_LABEL)
    ));
    if let Some(path) = attestation["signing_key"]["key_path"].as_str() {
        lines.push(format!("  signing key file: {path}"));
    }
    let store = &attestation["windows_key_store"];
    if store["probed"] == true {
        lines.push(format!(
            "  Windows keys: CNG Platform provider registered={} ; DPAPI={} (host capabilities, not used for signing)",
            store["cng_platform_provider_registered"],
            store["dpapi"].as_str().unwrap_or("unknown")
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tpmtool_ready_output() -> String {
        [
            "-TPM Present: True",
            "-TPM Version: 2.0",
            "-TPM Manufacturer ID: INTC",
            "-TPM Manufacturer Full Name: Intel",
            "-Is Initialized: True",
            "-Ready For Storage: True",
            "-Ready For Attestation: True",
            "-Is Capable For Attestation: True",
            "-TPM Has Vulnerable Firmware: False",
            "-TPM Spec Version: 1.59",
        ]
        .join("\n")
    }

    fn get_tpm_output() -> String {
        [
            "TpmPresent   : True",
            "TpmReady     : True",
            "TpmEnabled   : True",
            "TpmActivated : True",
            "TpmOwned     : True",
        ]
        .join("\n")
    }

    #[test]
    fn parses_tpmtool_present_and_ready() {
        let probe = ProbeResult::completed(0, tpmtool_ready_output(), "");
        let assessment = assess_tpm(Some(&probe), None);
        assert_eq!(assessment.state, TpmState::Ready);
        assert_eq!(assessment.present, Some(true));
        assert_eq!(assessment.ready, Some(true));
        assert_eq!(assessment.detector, "tpmtool getdeviceinformation");
        let raw = assessment.raw_presence.expect("raw presence");
        assert!(raw.contains("TPM Present: True"), "raw: {raw}");
        assert!(raw.contains("Ready For Attestation: True"), "raw: {raw}");
        assert!(raw.contains("TPM Manufacturer ID: INTC"), "raw: {raw}");
    }

    #[test]
    fn parses_get_tpm_present_and_ready_when_tpmtool_is_absent() {
        let probe = ProbeResult::spawn_failed("program not found");
        let get_tpm = ProbeResult::completed(0, get_tpm_output(), "");
        let assessment = assess_tpm(Some(&probe), Some(&get_tpm));
        assert_eq!(assessment.state, TpmState::Ready);
        assert_eq!(assessment.present, Some(true));
        assert_eq!(assessment.ready, Some(true));
        assert_eq!(assessment.detector, "Get-Tpm (PowerShell)");
    }

    #[test]
    fn present_without_readiness_is_present_not_ready() {
        let probe = ProbeResult::completed(0, "TPM Present: True\nTPM Version: 2.0", "");
        let assessment = assess_tpm(Some(&probe), None);
        assert_eq!(assessment.state, TpmState::Present);
        assert_eq!(assessment.present, Some(true));
        assert_eq!(assessment.ready, None);
        assert!(!assessment.detail.contains("ready (raw"));
    }

    #[test]
    fn explicitly_absent_tpm_is_absent() {
        let probe = ProbeResult::completed(0, "TPM Present: False\nTPM Ready: False", "");
        let assessment = assess_tpm(Some(&probe), None);
        assert_eq!(assessment.state, TpmState::Absent);
        assert_eq!(assessment.present, Some(false));
        assert_eq!(assessment.ready, Some(false));
    }

    #[test]
    fn missing_failed_and_timed_out_probes_are_unknown() {
        let none = assess_tpm(None, None);
        assert_eq!(none.state, TpmState::Unknown);
        assert!(none.detail.contains("no TPM probe was run"));
        assert!(none.raw_presence.is_none());

        let timed_out = ProbeResult::timed_out();
        let assessment = assess_tpm(Some(&timed_out), None);
        assert_eq!(assessment.state, TpmState::Unknown);
        assert!(assessment.detail.contains("timed out"));
        assert!(assessment.raw_presence.is_none());

        let failed = ProbeResult::completed(1, "", "access is denied");
        let assessment = assess_tpm(Some(&failed), None);
        assert_eq!(assessment.state, TpmState::Unknown);
    }

    #[test]
    fn get_tpm_requiring_admin_is_unknown_not_ready() {
        let tpmtool = ProbeResult::spawn_failed("not found");
        let get_tpm = ProbeResult::completed(
            0,
            "Administrator privilege is required to execute this command.",
            "",
        );
        let assessment = assess_tpm(Some(&tpmtool), Some(&get_tpm));
        assert_eq!(assessment.state, TpmState::Unknown);
        assert!(assessment.detail.contains("administrator privilege"));
    }

    #[test]
    fn one_good_probe_wins_over_a_failed_one() {
        let tpmtool = ProbeResult::completed(1, "", "tpmtool failed");
        let get_tpm = ProbeResult::completed(0, get_tpm_output(), "");
        let assessment = assess_tpm(Some(&tpmtool), Some(&get_tpm));
        assert_eq!(assessment.state, TpmState::Ready);
        assert_eq!(assessment.sources.len(), 2);
        assert_eq!(assessment.raw_presence.as_deref(), Some("TpmPresent   : True | TpmReady     : True | TpmEnabled   : True | TpmActivated : True"));
    }

    #[test]
    fn parses_windows_key_store_probe_output() {
        let store = parse_windows_key_store(
            "cng-platform=registered\ncng-software=registered\ndpapi=available\n",
        );
        assert_eq!(store.cng_platform_provider_registered, Some(true));
        assert_eq!(store.cng_software_provider_registered, Some(true));
        assert_eq!(store.dpapi.as_deref(), Some("available"));

        let store = parse_windows_key_store("cng-platform=absent\ndpapi=unavailable\n");
        assert_eq!(store.cng_platform_provider_registered, Some(false));
        assert_eq!(store.cng_software_provider_registered, None);
        assert_eq!(store.dpapi.as_deref(), Some("unavailable"));
    }

    #[test]
    fn report_never_claims_hardware_attestation() {
        let tpmtool = ProbeResult::completed(0, tpmtool_ready_output(), "");
        let key_store = ProbeResult::completed(
            0,
            "cng-platform=registered\ncng-software=registered\ndpapi=available\n",
            "",
        );
        let report = build_attestation_report(
            Some(&tpmtool),
            None,
            Some(&key_store),
            Some(r"C:\Users\test\.qat\keys\ledger.ed25519"),
        );
        assert_eq!(report["tpm"]["state"], "ready");
        assert_eq!(report["tpm"]["present"], true);
        assert_eq!(report["tpm"]["ready"], true);
        assert_eq!(report["signing_key"]["label"], SIGNING_KEY_LABEL);
        assert_eq!(report["signing_key"]["hardware_bound"], false);
        assert_eq!(report["hardware_attestation"]["performed"], false);
        assert_eq!(report["hardware_attestation"]["status"], "not_performed");
        assert!(report["hardware_attestation"]["detail"]
            .as_str()
            .unwrap_or("")
            .contains("does not request a TPM quote"));
        let rendered = render_attestation_lines(&report).join("\n");
        assert!(rendered.contains("TPM:          ready"));
        assert!(rendered.contains("TPM raw:      TPM Present: True"));
        assert!(rendered.contains("NOT PERFORMED"));
        assert!(rendered.contains("software-ed25519 (not hardware-bound)"));
        assert!(rendered.contains("DPAPI=available"));
        // The signing key label must never be presented as hardware-backed.
        assert!(!rendered
            .to_ascii_lowercase()
            .contains("hardware-bound ed25519"));
    }

    #[test]
    fn absent_tpm_report_is_honest_and_renders_absent() {
        let tpmtool = ProbeResult::completed(0, "TPM Present: False", "");
        let report = build_attestation_report(Some(&tpmtool), None, None, None);
        assert_eq!(report["tpm"]["state"], "absent");
        assert_eq!(report["tpm"]["present"], false);
        assert_eq!(report["signing_key"]["hardware_bound"], false);
        assert_eq!(report["hardware_attestation"]["performed"], false);
        let rendered = render_attestation_lines(&report).join("\n");
        assert!(rendered.contains("TPM:          absent"));
        assert!(rendered.contains("TPM raw:      TPM Present: False"));
        assert!(rendered.contains("software-ed25519 (not hardware-bound)"));
        assert!(rendered.contains("NOT PERFORMED"));
    }
}
