use std::sync::Arc;
use std::time::Duration;

use qat_core_lib::QatRuntime;
use qat_re::{DynamicBridge, FridaMode, FridaRequest, ReError};
use qat_scope::MintRequest;

struct EnvGuard {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

impl EnvGuard {
    fn set(key: &'static str, value: &str) -> Self {
        let previous = std::env::var_os(key);
        std::env::set_var(key, value);
        EnvGuard { key, previous }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var(self.key, value),
            None => std::env::remove_var(self.key),
        }
    }
}

#[test]
fn frida_scripts_are_real_and_mode_aware() {
    let request = FridaRequest::trace("adjust_sample").with_module("sample.dll");
    let script = request.script().expect("trace script");
    assert!(script.contains("'use strict';"));
    assert!(script.contains("Interceptor.attach(qatTarget"));
    assert!(script.contains("Module.findExportByName"));
    assert!(script.contains("DebugSymbol.fromName"));
    assert!(script.contains("\"sample.dll\""));
    assert!(script.contains("\"adjust_sample\""));
    assert!(script.contains("onEnter"));
    assert!(script.contains("onLeave"));
    assert!(script.contains("mode: \"trace\""));
    assert!(script.contains("send(event)"));

    let intercept = FridaRequest::intercept("take");
    let script = intercept.script().expect("intercept script");
    assert!(script.contains("mode: \"intercept\""));
    assert!(script.contains("Interceptor.attach"));

    let at = FridaRequest::at_address("0x401000", FridaMode::Trace);
    let script = at.script().expect("address script");
    assert!(script.contains("ptr(QAT_REQUEST.address)"));
    assert!(script.contains("function: null"));
    assert!(script.contains("address: \"0x401000\""));

    assert!(FridaRequest::at_address("not-hex", FridaMode::Trace)
        .script()
        .is_err());
    assert!(FridaRequest::trace("bad\nname").script().is_err());
    assert!(FridaRequest::trace("quote\"name").script().is_err());
    let empty = FridaRequest {
        module: None,
        function: None,
        address: None,
        mode: FridaMode::Trace,
    };
    assert!(matches!(empty.script(), Err(ReError::InvalidArgument(_))));
    assert!(DynamicBridge::script_for(&intercept).is_ok());

    // A real JavaScript parser (Node.js, when installed) validates the generated
    // script: Frida globals are unresolved, but the syntax must be sound.
    if let Some(node) = qat_re::process::find_in_path("node") {
        let directory = tempfile::tempdir().expect("tempdir");
        let script_path = directory.path().join("qat-frida-script.js");
        std::fs::write(&script_path, &script).expect("write generated script");
        let status = std::process::Command::new(node)
            .arg("--check")
            .arg(&script_path)
            .status()
            .expect("run node --check");
        assert!(
            status.success(),
            "node --check rejected the generated Frida script"
        );
    }
}

#[test]
fn dynamic_bridges_require_scope_then_fail_typed_when_tools_are_missing() {
    std::env::set_var("QAT_FORCE_LOCAL", "1");
    let directory = tempfile::tempdir().expect("tempdir");
    let runtime = Arc::new(QatRuntime::open(directory.path().join("home")).expect("runtime"));
    let bridge = DynamicBridge::new(runtime.clone());

    let target = directory.path().join("qat-dynamic-target.exe");
    std::fs::write(&target, b"qat dynamic scope target").expect("target file");
    let target_text = target.to_string_lossy().into_owned();
    let process_name = "qat-dynamic-target.exe".to_string();

    // Default deny: no token exists, so both bridges refuse before any tool lookup.
    let error = bridge
        .run_rizin(&target, &["aaa".to_string()], Duration::from_secs(1))
        .expect_err("rizin must be scope-gated");
    assert!(matches!(error, ReError::ScopeDenied(_)), "error={error:?}");
    let error = bridge
        .run_frida(&target_text, "console.log('qat');", Duration::from_secs(1))
        .expect_err("frida must be scope-gated");
    assert!(matches!(error, ReError::ScopeDenied(_)), "error={error:?}");

    // Mint exactly `instrument` on this process name.
    runtime
        .scope
        .mint(MintRequest {
            subject: "qat-re-test".to_string(),
            cidrs: Vec::new(),
            domains: Vec::new(),
            processes: vec![process_name],
            binary_sha256: Vec::new(),
            operations: vec!["instrument".to_string()],
            ttl_secs: 3600,
        })
        .expect("mint instrument token");

    // Scope now passes; the command allowlist is the next gate.
    let error = bridge
        .run_rizin(&target, &["!calc.exe".to_string()], Duration::from_secs(1))
        .expect_err("shell escape must be rejected");
    assert!(
        matches!(error, ReError::InvalidArgument(_)),
        "error={error:?}"
    );

    // Scope now passes; a pid is still not covered by a process-name grant.
    let error = bridge
        .run_frida("424242", "console.log('qat');", Duration::from_secs(1))
        .expect_err("pid is not granted");
    assert!(matches!(error, ReError::ScopeDenied(_)), "error={error:?}");

    // Force the missing-tool path deterministically on any host.
    let missing_rizin = directory.path().join("missing-rizin");
    let missing_frida = directory.path().join("missing-frida");
    let _rizin_guard = EnvGuard::set("QAT_RIZIN_BIN", &missing_rizin.to_string_lossy());
    let _frida_guard = EnvGuard::set("QAT_FRIDA_BIN", &missing_frida.to_string_lossy());

    let error = bridge
        .run_rizin(&target, &["aaa; aflj".to_string()], Duration::from_secs(1))
        .expect_err("rizin is forced missing");
    match error {
        ReError::ToolUnavailable { tool, hint } => {
            assert_eq!(tool, "rizin");
            assert!(!hint.is_empty());
        }
        other => panic!("expected ToolUnavailable, got {other:?}"),
    }
    let error = bridge
        .run_frida(&target_text, "console.log('qat');", Duration::from_secs(1))
        .expect_err("frida is forced missing");
    match error {
        ReError::ToolUnavailable { tool, hint } => {
            assert_eq!(tool, "frida");
            assert!(!hint.is_empty());
        }
        other => panic!("expected ToolUnavailable, got {other:?}"),
    }
}
