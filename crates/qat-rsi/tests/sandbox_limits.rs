//! Deterministic sandbox enforcement tests: fuel exhaustion, epoch wall-clock
//! interruption, input/output caps, malformed components, and the rule that a
//! tool becomes visible only after every sandbox assertion passes.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use qat_rsi::builder::{TEMPLATE_LIB_RS, TOOL_BODY_BEGIN, TOOL_BODY_END};
use qat_rsi::{HotToolRegistry, RsiError, SandboxConfig, TestCase, ToolBuilder, WasmToolRuntime};

fn test_target_dir() -> PathBuf {
    if let Some(explicit) = std::env::var_os("QAT_RSI_TEST_TARGET_DIR") {
        if !explicit.is_empty() {
            return PathBuf::from(explicit);
        }
    }
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("qat-rsi-cargo-target")
}

fn builder() -> ToolBuilder {
    ToolBuilder::new(test_target_dir()).with_timeout(Duration::from_secs(900))
}

/// Replace the template's marked tool-body region with a custom guest body.
fn with_tool_body(body: &str) -> String {
    let start = TEMPLATE_LIB_RS.find(TOOL_BODY_BEGIN).expect("begin marker");
    let end = TEMPLATE_LIB_RS.find(TOOL_BODY_END).expect("end marker") + TOOL_BODY_END.len();
    format!(
        "{}{}{}",
        &TEMPLATE_LIB_RS[..start],
        body,
        &TEMPLATE_LIB_RS[end..]
    )
}

fn spin_forever_source() -> String {
    with_tool_body(
        "struct Tool;\n\nimpl Guest for Tool {\n    fn run(_input: String) -> String {\n        loop {\n            core::hint::spin_loop();\n        }\n    }\n}\n\nexport!(Tool);\n",
    )
}

fn shout_source() -> String {
    with_tool_body(
        "struct Tool;\n\nimpl Guest for Tool {\n    fn run(input: String) -> String {\n        let mut output = input;\n        output.push('!');\n        output\n    }\n}\n\nexport!(Tool);\n",
    )
}

#[test]
fn fuel_and_epoch_limits_stop_a_hostile_infinite_loop_guest() {
    let built = builder()
        .build_source("spin-forever", "0.1.0", &spin_forever_source())
        .expect("the infinite-loop guest must compile");
    let runtime = WasmToolRuntime::new(SandboxConfig::default()).expect("sandbox runtime");
    let component = runtime.compile(&built.wasm).expect("component compiles");

    // Fuel is deterministic and traps with a sandbox violation, not a hang.
    let tight_fuel = SandboxConfig {
        fuel: 2_000_000,
        wall_timeout_ms: 10_000,
        ..SandboxConfig::default()
    };
    let error = runtime
        .invoke_with_config(&component, "x", &tight_fuel)
        .expect_err("fuel exhaustion must stop the infinite loop");
    assert!(
        matches!(&error, RsiError::Sandbox(message) if message.contains("fuel exhausted")),
        "expected a fuel-exhaustion sandbox error, got: {error}"
    );

    // Epoch interruption stops the loop even with an enormous fuel budget.
    let epoch_only = SandboxConfig {
        fuel: 5_000_000_000,
        wall_timeout_ms: 100,
        ..SandboxConfig::default()
    };
    let started = Instant::now();
    let error = runtime
        .invoke_with_config(&component, "x", &epoch_only)
        .expect_err("epoch interruption must stop the infinite loop");
    let elapsed = started.elapsed();
    assert!(
        matches!(&error, RsiError::Sandbox(message) if message.contains("wall-clock timeout")),
        "expected a wall-clock sandbox error, got: {error}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "epoch interruption should fire promptly, took {elapsed:?}"
    );

    // The same runtime still works afterwards: a trap never poisons a later call.
    let echo = builder()
        .build_source("echo-template", "0.1.0", TEMPLATE_LIB_RS)
        .expect("echo template compiles");
    let echo_component = runtime.compile(&echo.wasm).expect("echo compiles");
    assert_eq!(
        runtime
            .invoke(&echo_component, "still alive")
            .expect("echo")
            .output,
        "still alive"
    );
}

#[test]
fn input_output_and_configuration_limits_are_enforced() {
    let built = builder()
        .build_source("echo-template", "0.1.0", TEMPLATE_LIB_RS)
        .expect("echo template compiles");
    let runtime = WasmToolRuntime::new(SandboxConfig::default()).expect("sandbox runtime");
    let component = runtime.compile(&built.wasm).expect("component compiles");

    let small_input = SandboxConfig {
        max_input_bytes: 8,
        ..SandboxConfig::default()
    };
    let error = runtime
        .invoke_with_config(&component, "123456789", &small_input)
        .expect_err("oversized input must be rejected");
    assert!(
        matches!(&error, RsiError::Sandbox(message) if message.contains("input is 9 bytes")),
        "unexpected error: {error}"
    );

    let small_output = SandboxConfig {
        max_output_bytes: 4,
        ..SandboxConfig::default()
    };
    let error = runtime
        .invoke_with_config(&component, "hello", &small_output)
        .expect_err("oversized output must be rejected");
    assert!(
        matches!(&error, RsiError::Sandbox(message) if message.contains("output is 5 bytes")),
        "unexpected error: {error}"
    );

    let zero_fuel = SandboxConfig {
        fuel: 0,
        ..SandboxConfig::default()
    };
    let error = runtime
        .invoke_with_config(&component, "x", &zero_fuel)
        .expect_err("a zero fuel limit must be rejected, never silently disable the sandbox");
    assert!(matches!(&error, RsiError::Sandbox(_)));

    assert!(
        runtime.compile(b"not a wasm component").is_err(),
        "malformed bytes must fail component validation"
    );

    // Determinism: same component + input => same output, same fuel, every time.
    let first = runtime.invoke(&component, "qat").expect("first echo");
    assert_eq!(first.output, "qat");
    assert!(first.fuel_consumed > 0, "fuel metering must be active");
    for _ in 0..4 {
        let again = runtime.invoke(&component, "qat").expect("repeat echo");
        assert_eq!(again.output, first.output);
        assert_eq!(again.fuel_consumed, first.fuel_consumed);
        assert_eq!(again.fuel_limit, first.fuel_limit);
        assert_eq!(again.input_bytes, 3);
    }
}

#[test]
fn registry_mounts_only_after_every_sandbox_case_passes() {
    let echo = builder()
        .build_source("echo-template", "0.1.0", TEMPLATE_LIB_RS)
        .expect("echo template compiles");
    let registry = HotToolRegistry::new(SandboxConfig::default()).expect("registry");

    // No test cases: refuse to mount.
    let error = registry
        .mount_built(&echo, &[])
        .expect_err("mounting without sandbox cases must be refused");
    assert!(
        matches!(&error, RsiError::Sandbox(message) if message.contains("without at least one sandbox test case"))
    );
    assert!(registry.is_empty());

    // Wrong expectation: refuse to mount, nothing becomes visible.
    let error = registry
        .mount_built(&echo, &[TestCase::new("abc", "not abc")])
        .expect_err("a failing sandbox case must block the mount");
    assert!(
        matches!(&error, RsiError::Sandbox(message) if message.contains("sandbox test 1 of 1") && message.contains("produced")),
        "unexpected error: {error}"
    );
    assert!(registry.is_empty());
    assert!(registry.descriptor("echo-template").is_none());

    // Malformed component bytes never reach the registry either.
    let error = registry
        .mount_wasm(
            "bad-wasm",
            "0.1.0",
            b"garbage".to_vec(),
            None,
            &[TestCase::new("a", "a")],
        )
        .expect_err("invalid component bytes must be rejected");
    assert!(matches!(&error, RsiError::Sandbox(_)));
    assert!(registry.is_empty());

    // Correct expectations: mount and invoke.
    let mounted = registry
        .mount_built(&echo, &[TestCase::new("abc", "abc"), TestCase::new("", "")])
        .expect("correct sandbox cases mount the tool");
    assert!(!mounted.replaced);
    assert_eq!(mounted.sandbox.cases, 2);
    assert_eq!(mounted.sandbox.passed, 2);
    assert!(mounted.sandbox.max_fuel_consumed > 0);
    assert_eq!(registry.invoke("echo-template", "hello").unwrap(), "hello");
    let live_sha = mounted.descriptor.wasm_sha256.clone();

    // A second candidate with the same name that fails its sandbox must not
    // replace the live version.
    let shout = builder()
        .build_source("echo-template", "0.2.0", &shout_source())
        .expect("shout guest compiles");
    let error = registry
        .mount_built(&shout, &[TestCase::new("abc", "abc")])
        .expect_err("failing v2 candidate must not replace v1");
    assert!(matches!(&error, RsiError::Sandbox(_)));
    let live = registry.descriptor("echo-template").expect("v1 still live");
    assert_eq!(live.version, "0.1.0");
    assert_eq!(live.wasm_sha256, live_sha);
    assert_eq!(
        registry.invoke("echo-template", "still live").unwrap(),
        "still live"
    );

    // The same candidate with the right expectation hot-swaps atomically.
    let swapped = registry
        .mount_built(&shout, &[TestCase::new("abc", "abc!")])
        .expect("correct v2 candidate swaps in");
    assert!(swapped.replaced);
    assert_eq!(swapped.descriptor.version, "0.2.0");
    assert_eq!(
        swapped.descriptor.generation,
        mounted.descriptor.generation + 1
    );
    assert_eq!(registry.invoke("echo-template", "abc").unwrap(), "abc!");
}
