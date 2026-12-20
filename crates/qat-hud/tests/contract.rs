//! Headless public-API contract tests for `qat-hud`.
//!
//! These run with no desktop: pure state machines, allowlist validation,
//! synthetic observations and serialization only.

use std::time::Duration;

use qat_hud::{
    aggregate_state, build_debugger_args, normalized_command, validate_command, CaptureFrame,
    DebugBackend, DebugBridge, DebugTarget, FrameGuard, FrameGuardReason, FrameObservation,
    HudError, HudState, KillSwitchMachine, TargetBinding, UiaSnapshot, DOUBLE_ESC_WINDOW_MS,
};
use serde_json::Value;

#[test]
fn state_precedence_is_awaiting_then_working_then_processing_then_idle() {
    assert_eq!(aggregate_state(&[]), HudState::Idle);
    assert_eq!(
        aggregate_state(&[HudState::Idle, HudState::Processing]),
        HudState::Processing
    );
    assert_eq!(
        aggregate_state(&[HudState::Processing, HudState::Working]),
        HudState::Working
    );
    assert_eq!(
        aggregate_state(&[HudState::Working, HudState::Awaiting]),
        HudState::Awaiting
    );
    assert_eq!(
        HudState::aggregate_state(&[HudState::Error, HudState::Success]),
        HudState::Idle
    );
    assert_eq!(HudState::Awaiting.label(), "AWAITING YOU");
    assert_eq!(HudState::Working.as_str(), "working");
}

#[test]
fn kill_switch_machine_contract() {
    let mut machine = KillSwitchMachine::new();
    assert_eq!(machine.window_ms(), DOUBLE_ESC_WINDOW_MS);
    assert!(!machine.armed());
    assert_eq!(machine.feed_key(0x1B, 0), None);
    assert!(machine.armed());
    let event = machine.feed_key(0x1B, 899).expect("double escape event");
    assert_eq!(event.generation, 1);
    assert!(machine.triggered());
    assert_eq!(machine.generation(), 1);
    machine.reset();
    assert!(!machine.triggered());
    assert!(!machine.armed());

    // An expired first tap does not trigger; the late tap begins a new gesture.
    assert_eq!(machine.feed_key(0x1B, 2_000), None);
    assert_eq!(machine.feed_key(0x1B, 2_901), None);
    assert!(!machine.triggered());
    assert!(machine.feed_key(0x1B, 2_950).is_some());
    assert_eq!(machine.generation(), 2);
}

#[test]
fn capture_frame_pure_helpers_and_json_round_trip() {
    let frame = CaptureFrame {
        width: 2,
        height: 1,
        stride: 8,
        captured_at_us: 1_700_000_000_000_000,
        bgra: vec![0, 0, 255, 255, 0, 255, 0, 255],
    };
    assert_eq!(frame.pixel(0, 0), Some([0, 0, 255, 255]));
    assert_eq!(frame.pixel(1, 0), Some([0, 255, 0, 255]));
    assert_eq!(frame.pixel(2, 0), None);
    assert_eq!(frame.luma_thumbnail(2, 1).len(), 2);
    assert_eq!(frame.sha256_hex().len(), 64);
    assert!(frame.validate().is_ok());

    let json = serde_json::to_string(&frame).expect("serialize frame");
    let back: CaptureFrame = serde_json::from_str(&json).expect("deserialize frame");
    assert_eq!(back, frame);
    let value: Value = serde_json::from_str(&json).expect("json value");
    for key in ["width", "height", "stride", "captured_at_us", "bgra"] {
        assert!(value.get(key).is_some(), "missing `{key}`");
    }
}

#[test]
fn frame_guard_latches_on_wrong_owner_and_pid_reuse() {
    let bound = TargetBinding {
        pid: 1234,
        start_time: 99,
    };
    let other = TargetBinding {
        pid: 5678,
        start_time: 99,
    };
    let mut guard = FrameGuard::new(bound);
    assert!(guard.observe(&FrameObservation::healthy(bound)));
    assert!(!guard.is_latched());

    assert!(!guard.observe(&FrameObservation::wrong_owner(bound, other)));
    assert!(guard.is_latched());
    assert_eq!(guard.reason(), Some(FrameGuardReason::WrongOwner));
    assert!(
        !guard.observe(&FrameObservation::healthy(bound)),
        "latch is permanent"
    );

    let mut reused = FrameGuard::new(bound);
    assert!(!reused.allow(Some(bound), Some(bound.start_time + 1)));
    assert_eq!(reused.reason(), Some(FrameGuardReason::PidReused));

    let mut exited = FrameGuard::new(bound);
    assert!(!exited.allow(Some(bound), None));
    assert_eq!(exited.reason(), Some(FrameGuardReason::TargetExited));

    let mut open = FrameGuard::unbound();
    assert!(open.allow(None, None));
    assert!(!open.is_latched());

    let serialized = serde_json::to_value(FrameObservation::healthy(bound)).expect("serialize");
    assert_eq!(serialized["owner"]["pid"], 1234);
    assert_eq!(serialized["owner"]["start_time"], 99);
    assert_eq!(serialized["observed_start_time"], 99);
}

#[test]
fn debugger_allowlist_is_fail_closed() {
    for command in [
        "lm",
        "lm m nt*",
        "k",
        "kn 8",
        "~*k",
        "r rip",
        "u 0x401000 L 20",
        "db 0x1000",
        "dq 0x1000 L 4",
        ".lastevent",
        "!analyze -v",
        "q",
        "qd",
    ] {
        assert!(
            validate_command(command).is_ok(),
            "{command} should be allowed"
        );
    }
    for command in [
        "lm; .shell calc",
        "lm | r",
        "lm && calc",
        "lm\n.shell calc",
        ".shell calc",
        ".load evil.dll",
        "g",
        "bp 0x401000",
        "r rip = 0",
        "u 0x401000; .shell calc",
        "?? 1+1",
        "!analyze -v -hang",
        "",
    ] {
        assert!(
            matches!(
                validate_command(command),
                Err(HudError::DebugCommandRejected(_))
            ),
            "{command:?} must be rejected"
        );
    }
    assert_eq!(
        normalized_command("  lm   m  nt* ").expect("valid"),
        "lm m nt*"
    );
}

#[test]
fn debugger_argument_shapes_are_deterministic() {
    let attach = DebugTarget::Attach { pid: 1234 };
    assert_eq!(
        build_debugger_args(DebugBackend::Cdb, &attach, "lm"),
        vec![
            "-p".to_string(),
            "1234".to_string(),
            "-c".to_string(),
            "lm; q".to_string()
        ]
    );
    assert_eq!(build_debugger_args(DebugBackend::Cdb, &attach, "q")[3], "q");
    assert_eq!(
        build_debugger_args(DebugBackend::X64Dbg, &attach, "r rip"),
        vec!["-pid", "1234", "-c", "r rip"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>()
    );
}

#[test]
fn debug_bridge_detection_is_well_formed() {
    let bridge = DebugBridge::detect();
    assert_eq!(bridge.available().len(), bridge.installations().len());
    assert_eq!(bridge.is_available(), !bridge.installations().is_empty());
    // Commands are rejected before a debugger is even looked up.
    let outcome = bridge.execute("1234", ".shell calc", Duration::from_secs(1));
    assert!(matches!(outcome, Err(HudError::DebugCommandRejected(_))));
    // A bad target is rejected after the command passes the allowlist.
    let outcome = bridge.execute("", "lm", Duration::from_secs(1));
    assert!(matches!(
        outcome,
        Err(HudError::InvalidArgument(_)) | Err(HudError::NoDebugger)
    ));
}

#[test]
fn uia_snapshot_is_redacted_and_serializable() {
    let snapshot = UiaSnapshot {
        foreground_title: "QAT".to_string(),
        elements: vec![qat_hud::UiaElement {
            role: "field".to_string(),
            name: "Password".to_string(),
            automation_id: "pwd".to_string(),
            value: None,
            bounds: [1, 2, 3, 4],
            enabled: true,
            focused: false,
            is_password: true,
        }],
        truncated: false,
    };
    let value = serde_json::to_value(&snapshot).expect("serialize snapshot");
    assert_eq!(value["elements"][0]["is_password"], true);
    assert!(value["elements"][0]["value"].is_null());
    let back: UiaSnapshot = serde_json::from_value(value).expect("deserialize snapshot");
    assert_eq!(back, snapshot);
}

#[test]
fn hud_error_displays_its_context() {
    let error = HudError::DebugCommandRejected("chained commands are not allowed".to_string());
    let text = error.to_string();
    assert!(text.contains("debugger command rejected"));
    assert!(text.contains("chained commands are not allowed"));
    let error = HudError::NoDebugger;
    assert!(error.to_string().contains("cdb"));
}
