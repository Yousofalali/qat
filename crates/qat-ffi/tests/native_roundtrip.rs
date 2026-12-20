//! The HUD talks to this crate. These assertions fail if init, ping or
//! snapshot cannot produce a verified ledger projection.

use std::sync::{Mutex, MutexGuard};

use serde_json::Value;

/// `qat_init` replaces process-global `STATE`. Parallel tests would otherwise
/// observe whichever temporary home won the race.
static FFI_TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock_ffi_tests() -> MutexGuard<'static, ()> {
    FFI_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn parse(raw: String) -> Value {
    serde_json::from_str(&raw).unwrap_or_else(|error| panic!("invalid JSON: {error}\n{raw}"))
}

#[test]
fn hud_native_path_init_ping_and_snapshot_are_real() {
    let _guard = lock_ffi_tests();
    let dir = tempfile::tempdir().expect("tempdir");
    std::env::set_var("QAT_FORCE_LOCAL", "1");
    let init = parse(qat_ffi::qat_init(Some(dir.path().display().to_string())));
    assert_eq!(init["ok"], true, "{init}");
    assert_eq!(init["evidence"]["verified"], true, "{init}");
    assert!(init["stats"]["nodes"].as_u64().unwrap_or(0) >= 1);

    let ping = parse(qat_ffi::qat_command("ping".to_string()));
    assert_eq!(ping["ok"], true, "{ping}");
    assert!(
        ping["output"]
            .as_str()
            .unwrap_or("")
            .contains("core online"),
        "{ping}"
    );

    let snapshot = parse(qat_ffi::qat_snapshot());
    assert_eq!(snapshot["ok"], true, "{snapshot}");
    assert_eq!(snapshot["evidence"]["verified"], true, "{snapshot}");
    std::env::remove_var("QAT_FORCE_LOCAL");
}

#[test]
fn hud_native_path_failed_home_is_an_error_not_a_verified_snapshot() {
    let _guard = lock_ffi_tests();
    std::env::set_var("QAT_FORCE_LOCAL", "1");
    let file_home = tempfile::NamedTempFile::new().expect("temp file");
    let blocked = parse(qat_ffi::qat_init(Some(
        file_home.path().display().to_string(),
    )));
    assert_eq!(blocked["ok"], false, "{blocked}");
    assert!(!blocked["error"].as_str().unwrap_or("").is_empty());
    assert!(blocked.get("evidence").is_none() || blocked["evidence"]["verified"] != true);
    std::env::remove_var("QAT_FORCE_LOCAL");
}
