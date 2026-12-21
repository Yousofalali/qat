//! `qat kill` — operator kill switch for mediated MCP tool calls.
//!
//! Arming writes `<QAT_HOME>/kill-switch.json`. While the switch is armed,
//! `qat proxy` denies every `tools/call` and the stdio MCP server refuses
//! `tools/call`. Handshake methods (`initialize`, `tools/list`, ping) still
//! pass so a client can see the gate is alive.
//!
//! What this command does **not** do:
//!
//! * It does not stop an in-flight child process or an already-forwarded call.
//! * It does not revoke capability tokens or seal the ledger.
//! * It is not the HUD double-Esc switch. That switch still only gates new
//!   HUD-initiated analysis/synthesis.
//! * A missing marker means the switch is disarmed. A present but unreadable
//!   or malformed marker is treated as armed (fail closed). A lookup error
//!   other than a missing path also fails closed.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use chrono::{SecondsFormat, Utc};
use clap::Args;
use qat_core_lib::ledger::{EvidenceClass, NodeDraft, NodeKind};
use qat_core_lib::QatRuntime;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// File name of the kill-switch marker under the QAT home.
pub const MARKER_NAME: &str = "kill-switch.json";
/// Wire format written into the marker.
pub const MARKER_FORMAT: &str = "qat-kill-switch/1";

/// Arguments for `qat kill`.
#[derive(Debug, Args, Clone)]
pub struct KillArgs {
    /// Disarm the kill switch. New mediated `tools/call` requests are evaluated again.
    #[arg(long)]
    pub reset: bool,
    /// Print the current kill-switch state and exit without changing it.
    #[arg(long)]
    pub status: bool,
    /// Operator note stored on the marker and the signed ledger record.
    #[arg(long, value_name = "TEXT")]
    pub reason: Option<String>,
    /// QAT home that holds the marker, ledger and keys (default: QAT_HOME or ~/.qat).
    #[arg(long, value_name = "DIR", env = "QAT_HOME")]
    pub home: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

/// On-disk kill-switch marker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KillSwitchMarker {
    /// Format identifier; unknown formats fail closed.
    pub format: String,
    /// True while mediated `tools/call` must be denied.
    pub armed: bool,
    /// Increments once per successful arm.
    pub generation: u64,
    /// UTC timestamp of the last arm or reset.
    pub updated_at: String,
    /// Optional operator note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Resolved kill-switch state for one QAT home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillSwitchState {
    /// True when mediated tool calls must be denied.
    pub armed: bool,
    /// Last recorded generation, or 0 when no marker exists.
    pub generation: u64,
    /// Why the switch is considered armed, when it is.
    pub detail: String,
    /// Marker path that was inspected.
    pub path: PathBuf,
}

/// Path of the kill-switch marker under `home`.
pub fn marker_path(home: &Path) -> PathBuf {
    home.join(MARKER_NAME)
}

/// True when `QAT_KILL_SWITCH` is set to a truthy value (`1`, `true`, `yes`, `on`).
pub fn env_forces_armed() -> bool {
    match std::env::var("QAT_KILL_SWITCH") {
        Ok(value) => matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

/// Inspect the kill switch for `home`. Unreadable or malformed markers fail closed.
/// Only a definitive missing path is treated as disarmed.
pub fn inspect(home: &Path) -> KillSwitchState {
    let path = marker_path(home);
    if env_forces_armed() {
        return KillSwitchState {
            armed: true,
            generation: read_generation(&path).unwrap_or(0),
            detail: "QAT_KILL_SWITCH is set".to_string(),
            path,
        };
    }
    match marker_presence(home, &path) {
        MarkerPresence::Missing => {
            return KillSwitchState {
                armed: false,
                generation: 0,
                detail: "kill switch is disarmed".to_string(),
                path,
            };
        }
        MarkerPresence::Unreadable(error) => {
            return KillSwitchState {
                armed: true,
                generation: 0,
                detail: format!("kill-switch marker is unreadable; failing closed: {error}"),
                path,
            };
        }
        MarkerPresence::Present => {}
    }
    match read_marker(&path) {
        Ok(marker) if marker.format == MARKER_FORMAT && !marker.armed => KillSwitchState {
            armed: false,
            generation: marker.generation,
            detail: "kill switch is disarmed".to_string(),
            path,
        },
        Ok(marker) if marker.format == MARKER_FORMAT && marker.armed => KillSwitchState {
            armed: true,
            generation: marker.generation,
            detail: marker
                .reason
                .filter(|reason| !reason.trim().is_empty())
                .unwrap_or_else(|| "kill switch is armed".to_string()),
            path,
        },
        Ok(_) => KillSwitchState {
            armed: true,
            generation: 0,
            detail: "kill-switch marker has an unknown format; failing closed".to_string(),
            path,
        },
        Err(error) => KillSwitchState {
            armed: true,
            generation: 0,
            detail: format!("kill-switch marker is unreadable; failing closed: {error}"),
            path,
        },
    }
}

/// True when mediated `tools/call` must be denied for `home`.
pub fn is_armed(home: &Path) -> bool {
    inspect(home).armed
}

enum MarkerPresence {
    Missing,
    Present,
    Unreadable(std::io::Error),
}

fn marker_presence(home: &Path, path: &Path) -> MarkerPresence {
    match fs::metadata(home) {
        Err(error) if error.kind() == ErrorKind::NotFound => return MarkerPresence::Missing,
        Err(error) => return MarkerPresence::Unreadable(error),
        Ok(meta) if !meta.is_dir() => {
            return MarkerPresence::Unreadable(std::io::Error::new(
                ErrorKind::NotADirectory,
                format!("QAT home is not a directory: {}", home.display()),
            ));
        }
        Ok(_) => {}
    }
    match fs::symlink_metadata(path) {
        Ok(_) => MarkerPresence::Present,
        Err(error) if error.kind() == ErrorKind::NotFound => MarkerPresence::Missing,
        Err(error) => MarkerPresence::Unreadable(error),
    }
}

fn read_generation(path: &Path) -> Option<u64> {
    read_marker(path).ok().map(|marker| marker.generation)
}

fn read_marker(path: &Path) -> Result<KillSwitchMarker> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading kill-switch marker {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("parsing kill-switch marker {}", path.display()))
}

fn write_marker(path: &Path, marker: &KillSwitchMarker) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating QAT home {}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec_pretty(marker).context("serializing kill-switch marker")?;
    fs::write(&tmp, body).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn record_event(runtime: &QatRuntime, label: &str, armed: bool, generation: u64, reason: &str) {
    let draft = NodeDraft::new(NodeKind::OperatorDecision, label, EvidenceClass::Observed)
        .attribute("component", "qat-kill")
        .attribute("armed", armed)
        .attribute("generation", generation)
        .attribute("reason", reason);
    if let Err(error) = runtime.ledger.append_node(draft) {
        eprintln!("qat kill: ledger record failed: {error}");
    }
}

/// Arm, reset or report the kill switch.
pub fn run_kill(args: &KillArgs) -> Result<()> {
    if args.reset && args.status {
        return Err(anyhow!("pass either --reset or --status, not both"));
    }
    let home = args.home.clone().unwrap_or_else(qat_core_lib::data_dir);

    if args.status {
        return print_state(&inspect(&home), args.json);
    }

    fs::create_dir_all(&home).with_context(|| format!("creating QAT home {}", home.display()))?;
    let path = marker_path(&home);
    let previous = inspect(&home);
    if args.reset {
        let marker = KillSwitchMarker {
            format: MARKER_FORMAT.to_string(),
            armed: false,
            generation: previous.generation,
            updated_at: now_iso(),
            reason: args.reason.clone(),
        };
        write_marker(&path, &marker)?;
        record_event_best_effort(
            &home,
            "kill switch reset",
            false,
            marker.generation,
            args.reason.as_deref().unwrap_or("operator reset"),
        );
        return print_state(&inspect(&home), args.json);
    }

    let generation = previous.generation.saturating_add(1);
    let reason = args
        .reason
        .clone()
        .unwrap_or_else(|| "operator armed the kill switch".to_string());
    let marker = KillSwitchMarker {
        format: MARKER_FORMAT.to_string(),
        armed: true,
        generation,
        updated_at: now_iso(),
        reason: Some(reason.clone()),
    };
    write_marker(&path, &marker)?;
    record_event_best_effort(&home, "kill switch armed", true, generation, &reason);
    print_state(&inspect(&home), args.json)
}

fn record_event_best_effort(home: &Path, label: &str, armed: bool, generation: u64, reason: &str) {
    match QatRuntime::open(home) {
        Ok(runtime) => record_event(&runtime, label, armed, generation, reason),
        Err(error) => eprintln!("qat kill: ledger record failed: {error}"),
    }
}

fn print_state(state: &KillSwitchState, json_out: bool) -> Result<()> {
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "armed": state.armed,
                "generation": state.generation,
                "detail": state.detail,
                "path": state.path,
                "format": MARKER_FORMAT,
            }))?
        );
    } else if state.armed {
        println!(
            "kill switch ARMED (generation {}): {}",
            state.generation, state.detail
        );
        println!("mediated tools/call requests are denied until `qat kill --reset`");
    } else {
        println!(
            "kill switch disarmed (generation {}): {}",
            state.generation, state.detail
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_marker_is_disarmed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = inspect(dir.path());
        assert!(!state.armed);
        assert_eq!(state.generation, 0);
    }

    #[test]
    fn malformed_marker_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(marker_path(dir.path()), "{not-json").expect("write");
        let state = inspect(dir.path());
        assert!(state.armed);
        assert!(state.detail.contains("failing closed"));
    }

    #[test]
    fn unknown_format_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(
            marker_path(dir.path()),
            r#"{"format":"other","armed":false,"generation":1,"updated_at":"t"}"#,
        )
        .expect("write");
        assert!(inspect(dir.path()).armed);
    }

    #[test]
    fn armed_marker_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = KillSwitchMarker {
            format: MARKER_FORMAT.to_string(),
            armed: true,
            generation: 3,
            updated_at: "2026-12-21T00:00:00.000Z".to_string(),
            reason: Some("test".to_string()),
        };
        write_marker(&marker_path(dir.path()), &marker).expect("write");
        let state = inspect(dir.path());
        assert!(state.armed);
        assert_eq!(state.generation, 3);
        assert_eq!(state.detail, "test");
    }

    #[test]
    fn lookup_error_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("not-a-directory");
        fs::write(&home, "x").expect("write");
        let state = inspect(&home);
        assert!(state.armed);
        assert!(state.detail.contains("failing closed"));
    }
}
