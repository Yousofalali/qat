//! QAT HUD (`qat-hud`): the Windows-native operator perception and control surface.
//!
//! The crate fuses the HUD state model (jarvis), the Windows desktop capture and
//! low-level keyboard hook machinery (DeskDive), UI Automation privacy rules,
//! process-instance isolation and background-app containment (open-skydive), and
//! the fail-closed debugger command allowlist (binary-mcp).
//!
//! Every fallible operation returns [`HudError`]. The pure state machines
//! ([`HudState`], [`KillSwitchMachine`], [`FrameGuard`], the debugger command
//! validator) are always compiled and tested without a desktop; only the
//! Windows-backed calls are gated behind `cfg(windows)` and return
//! [`HudError::Unsupported`] on other platforms.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod capture;
pub mod debug_bridge;
pub mod engine;
pub mod isolation;
pub mod kill_switch;
pub mod state;
pub mod target;
pub mod uia;

mod capabilities;
mod sys;

pub use capabilities::{capabilities, HudCapabilities};
pub use capture::{capture_primary, CaptureFrame};
pub use debug_bridge::{
    build_debugger_args, detect_debuggers, normalized_command, validate_command, DebugBackend,
    DebugBridge, DebugOutput, DebugTarget, DebuggerInstallation,
};
pub use engine::HudEngine;
pub use isolation::IsolatedProcess;
pub use kill_switch::{KillSwitchEvent, KillSwitchHandle, KillSwitchMachine, DOUBLE_ESC_WINDOW_MS};
pub use state::{aggregate_state, HudState};
pub use target::{
    bind_pid, bind_process_name, process_start_time, FrameGuard, FrameGuardReason,
    FrameObservation, TargetBinding,
};
pub use uia::{capture_uia_tree, UiaElement, UiaSnapshot};

use thiserror::Error;

/// Errors produced by any QAT HUD operation.
#[derive(Debug, Error)]
pub enum HudError {
    /// Operating-system I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization failure while emitting a DTO.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// A Windows API call failed (message text includes the Win32 context).
    #[error("windows error: {0}")]
    Windows(String),
    /// UI Automation could not initialize or traverse the tree.
    #[error("ui automation error: {0}")]
    Uia(String),
    /// The operation is not implemented on the host platform (everything is
    /// implemented on Windows; other platforms fail closed).
    #[error("unsupported on this platform: {0}")]
    Unsupported(String),
    /// A caller-supplied argument is invalid.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// A process, executable, or window could not be found.
    #[error("not found: {0}")]
    NotFound(String),
    /// The low-level keyboard hook could not be installed or torn down.
    #[error("kill switch error: {0}")]
    KillSwitch(String),
    /// Windows Job Object isolation could not be established or enforced.
    #[error("process isolation error: {0}")]
    Isolation(String),
    /// A debugger command was rejected by the fail-closed allowlist.
    #[error("debugger command rejected: {0}")]
    DebugCommandRejected(String),
    /// Neither cdb, WinDbg, nor x64dbg was detected on this host.
    #[error("no supported debugger found (looked for cdb.exe, windbg.exe and x64dbg.exe)")]
    NoDebugger,
    /// The debugger exceeded the caller's timeout and was terminated.
    #[error("debugger command timed out after {0} ms")]
    DebuggerTimeout(u64),
    /// The debugger process could not be started, or its output could not be read.
    #[error("debugger execution failed: {0}")]
    DebuggerFailed(String),
    /// Publishing HUD telemetry on the QAT runtime bus failed.
    #[error("runtime bus error: {0}")]
    Runtime(String),
}

#[cfg(windows)]
impl From<windows::core::Error> for HudError {
    fn from(error: windows::core::Error) -> Self {
        HudError::Windows(error.message().to_string())
    }
}

/// Convenience alias used throughout the crate and its consumers.
pub type HudResult<T> = Result<T, HudError>;
