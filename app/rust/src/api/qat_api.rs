//! Flutter-facing API. Every function returns JSON produced by the Rust QAT core.

use qat_ffi as service;

/// Synchronous liveness call.
#[flutter_rust_bridge::frb(sync)]
pub fn qat_ping() -> String {
    service::ffi_ping()
}

/// Initialize the runtime under an optional home directory and return the dashboard snapshot.
#[flutter_rust_bridge::frb(sync)]
pub fn qat_init(home: Option<String>) -> String {
    service::qat_init(home)
}

/// Return the current HUD projection.
#[flutter_rust_bridge::frb(sync)]
pub fn qat_snapshot() -> String {
    service::qat_snapshot()
}

/// Execute one command-deck request.
#[flutter_rust_bridge::frb(sync)]
pub fn qat_command(input: String) -> String {
    service::qat_command(input)
}

/// Deterministic ledger checkout for the time-travel scrubber.
#[flutter_rust_bridge::frb(sync)]
pub fn qat_checkout(target: String) -> String {
    service::qat_checkout(target)
}

/// Export a signed Sijill proof (JSON or Markdown).
#[flutter_rust_bridge::frb(sync)]
pub fn qat_export_proof(target: String, format: String) -> String {
    service::qat_export_proof(target, format)
}

/// Run the binary analysis workbench on a path.
#[flutter_rust_bridge::frb(sync)]
pub fn qat_analyze(path: String) -> String {
    service::qat_analyze(path)
}

/// Compile, test and hot-mount a synthesized Wasm tool.
#[flutter_rust_bridge::frb(sync)]
pub fn qat_rsi_synthesize() -> String {
    service::qat_rsi_synthesize()
}

/// Arm the hardware double-Esc kill switch.
#[flutter_rust_bridge::frb(sync)]
pub fn qat_arm_kill_switch() -> String {
    service::qat_arm_kill_switch()
}

/// Reset the kill-switch generation after acknowledgement.
#[flutter_rust_bridge::frb(sync)]
pub fn qat_reset_kill_switch() -> String {
    service::qat_reset_kill_switch()
}

#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
    flutter_rust_bridge::setup_default_user_utils();
}
