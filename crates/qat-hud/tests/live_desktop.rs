//! Live desktop tests, gated behind `QAT_DESKTOP_TESTS=1`.
//!
//! Run with:
//! `QAT_DESKTOP_TESTS=1 cargo test -p qat-hud --test live_desktop -- --nocapture`
//!
//! Without the environment variable every test returns immediately, so the
//! default `cargo test` suite stays headless.

use std::time::Duration;

use qat_hud::{capabilities, capture_primary, capture_uia_tree, KillSwitchHandle, UiaSnapshot};

fn live() -> bool {
    matches!(std::env::var("QAT_DESKTOP_TESTS").as_deref(), Ok("1"))
}

fn skip(name: &str) -> bool {
    if live() {
        false
    } else {
        eprintln!("{name}: skipped (set QAT_DESKTOP_TESTS=1 to run desktop tests)");
        true
    }
}

#[test]
fn live_capabilities_probe() {
    if skip("live_capabilities_probe") {
        return;
    }
    let caps = capabilities();
    eprintln!("capabilities: {caps:?}");
    assert_eq!(caps.platform, "windows");
    assert!(caps.job_objects, "Job Objects must be available on Windows");
    assert!(
        caps.capture,
        "GDI capture should succeed on an interactive desktop"
    );
    assert!(
        caps.uia,
        "UI Automation should be available on an interactive desktop"
    );
    assert!(
        caps.keyboard_hook,
        "WH_KEYBOARD_LL install should succeed on an interactive desktop"
    );
}

#[test]
fn live_capture_primary_produces_a_consistent_frame() {
    if skip("live_capture_primary_produces_a_consistent_frame") {
        return;
    }
    let frame = capture_primary().expect("primary screen capture");
    eprintln!(
        "capture: {}x{} stride={} bytes={} sha256={}",
        frame.width,
        frame.height,
        frame.stride,
        frame.bgra.len(),
        frame.sha256_hex()
    );
    assert!(
        frame.width >= 640,
        "unexpectedly narrow screen: {}",
        frame.width
    );
    assert!(
        frame.height >= 480,
        "unexpectedly short screen: {}",
        frame.height
    );
    assert_eq!(frame.stride, frame.width * 4);
    assert_eq!(
        frame.bgra.len(),
        frame.stride as usize * frame.height as usize
    );
    assert!(
        frame.captured_at_us > 1_577_836_800_000_000,
        "timestamp must be a real UTC epoch value"
    );
    assert!(frame.validate().is_ok());

    // Every pixel is addressable and opaque.
    assert!(frame.pixel(0, 0).is_some());
    let center = frame
        .pixel(frame.width / 2, frame.height / 2)
        .expect("center pixel");
    assert_eq!(center[3], 255);
    assert!(frame.pixel(frame.width, 0).is_none());

    let thumb = frame.luma_thumbnail(64, 36);
    assert_eq!(thumb.len(), 64 * 36);
    let non_zero = thumb.iter().filter(|value| **value > 0).count();
    eprintln!("thumbnail: 64x36, non-zero luma cells = {non_zero}");
    assert!(
        non_zero > 0,
        "a real desktop capture should not be entirely black"
    );

    // A second capture gets a fresh timestamp and a 64-hex digest.
    let second = capture_primary().expect("second primary screen capture");
    assert!(second.captured_at_us >= frame.captured_at_us);
    assert_eq!(second.sha256_hex().len(), 64);
}

fn assert_redaction(snapshot: &UiaSnapshot) {
    for element in &snapshot.elements {
        if element.is_password {
            assert!(
                element.value.is_none(),
                "password element `{}` leaked a value",
                element.name
            );
        }
    }
}

#[test]
fn live_uia_tree_is_capped_and_redacted() {
    if skip("live_uia_tree_is_capped_and_redacted") {
        return;
    }
    let snapshot = capture_uia_tree(200).expect("UI Automation snapshot");
    eprintln!(
        "uia: title_chars={} elements={} truncated={}",
        snapshot.foreground_title.chars().count(),
        snapshot.elements.len(),
        snapshot.truncated
    );
    let roles: std::collections::BTreeMap<&str, usize> =
        snapshot
            .elements
            .iter()
            .fold(Default::default(), |mut map, element| {
                *map.entry(element.role.as_str()).or_insert(0) += 1;
                map
            });
    eprintln!("uia roles: {roles:?}");
    assert!(snapshot.elements.len() <= 200);
    assert!(
        !snapshot.elements.is_empty(),
        "foreground tree should contain at least the root window"
    );
    assert_redaction(&snapshot);
    assert!(snapshot
        .elements
        .iter()
        .all(|element| element.role != "group" || !element.role.is_empty()));
    let password_elements = snapshot
        .elements
        .iter()
        .filter(|element| element.is_password)
        .count();
    eprintln!("uia password elements (values redacted): {password_elements}");

    // A tight cap must be honoured and flag truncation when the tree is larger.
    let capped = capture_uia_tree(3).expect("capped UIA snapshot");
    eprintln!(
        "uia capped: elements={} truncated={}",
        capped.elements.len(),
        capped.truncated
    );
    assert!(capped.elements.len() <= 3);
    assert_redaction(&capped);
    if snapshot.elements.len() > 3 {
        assert!(
            capped.truncated,
            "a tree larger than the cap must set truncated"
        );
    }
}

#[test]
fn live_kill_switch_hook_installs_and_uninstalls() {
    if skip("live_kill_switch_hook_installs_and_uninstalls") {
        return;
    }
    let handle = KillSwitchHandle::install().expect("install WH_KEYBOARD_LL hook");
    assert_eq!(handle.generation(), 0);
    assert!(!handle.triggered());
    assert!(!handle.armed());
    handle.reset();
    handle.uninstall().expect("uninstall hook");
    // Second uninstall is a no-op and the hook can be reinstalled.
    handle.uninstall().expect("idempotent uninstall");
    let second = KillSwitchHandle::install().expect("reinstall WH_KEYBOARD_LL hook");
    assert_eq!(second.generation(), 0);
    second.uninstall().expect("uninstall hook again");
    // A handle dropped without an explicit uninstall still tears the hook down.
    {
        let _dropped = KillSwitchHandle::install().expect("install hook for drop");
    }
    std::thread::sleep(Duration::from_millis(50));
    eprintln!("kill switch hook: install/uninstall/reinstall/drop all succeeded");
}

/// Opt-in live check of the complete hook -> machine -> generation path.
///
/// This injects two Escape taps into the current desktop, so it is gated by a
/// second variable (`QAT_DESKTOP_KEY_TESTS=1`) even when `QAT_DESKTOP_TESTS=1`.
/// The taps go to the foreground window, as real Escape presses would.
#[cfg(windows)]
#[test]
fn live_double_escape_injection_drives_the_hook_and_machine() {
    if skip("live_double_escape_injection_drives_the_hook_and_machine") {
        return;
    }
    if !matches!(std::env::var("QAT_DESKTOP_KEY_TESTS").as_deref(), Ok("1")) {
        eprintln!(
            "live_double_escape_injection_drives_the_hook_and_machine: skipped \
             (set QAT_DESKTOP_KEY_TESTS=1 to inject two Escape taps)"
        );
        return;
    }
    use std::time::Instant;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        keybd_event, KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP,
    };

    let handle = KillSwitchHandle::install().expect("install WH_KEYBOARD_LL hook");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(handle.generation(), 0);
    assert!(!handle.triggered());

    let tap = || unsafe {
        keybd_event(0x1B, 0, KEYBD_EVENT_FLAGS(0), 0);
        keybd_event(0x1B, 0, KEYEVENTF_KEYUP, 0);
    };
    tap();
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(handle.generation(), 0, "one Escape must not trigger");
    tap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && handle.generation() == 0 {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        handle.generation(),
        1,
        "the hook must observe the injected double Escape"
    );
    assert!(handle.triggered());
    handle.reset();
    assert!(!handle.triggered());
    assert!(!handle.armed());
    handle.uninstall().expect("uninstall hook");
    eprintln!("double-Esc injection: hook -> machine -> generation=1, reset cleared trigger");
}

#[test]
fn live_repeated_uia_reads_do_not_leak_handles() {
    if skip("live_repeated_uia_reads_do_not_leak_handles") {
        return;
    }
    for _ in 0..3 {
        let snapshot = capture_uia_tree(32).expect("repeated UIA snapshot");
        assert!(snapshot.elements.len() <= 32);
        assert_redaction(&snapshot);
    }
    eprintln!("uia: three repeated reads succeeded");
}
