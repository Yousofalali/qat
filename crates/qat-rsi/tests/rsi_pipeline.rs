//! End-to-end verification of the QAT RSI pipeline.
//!
//! These tests really invoke `cargo build --target wasm32-wasip2 --release`
//! through the embedded tool template (shared Cargo target cache, first run
//! may take a few minutes), sandbox-test the compiled component, hot-load it
//! into the live registry, invoke it, hot-swap to a second version, invoke
//! again, and finally distill + verify an Ed25519-signed skill bundle.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use qat_core_lib::ledger::{EvidenceClass, NodeKind};
use qat_core_lib::QatRuntime;
use qat_rsi::{
    Episode, EpisodeOutcome, EpisodeStep, Example, HotToolRegistry, RsiEngine, RsiEngineConfig,
    SandboxConfig, SynthesisBackend, SynthesisRequest, TemplateSynthesizer, ToolBuilder,
    ToolOperation,
};

const TOOL: &str = "qat-json";
const SAMPLE_INPUT: &str = "{\"b\":2,\"a\":1}";
const V1_OUTPUT: &str = "{\"a\":1,\"b\":2}";
const V2_INPUT: &str = "b=2\na=1";
const V2_OUTPUT: &str = "{\"a\":\"1\",\"b\":\"2\"}";
// Input that both versions accept, with distinct outputs: invalid JSON for
// v1 (JSON normalize) and a valid key=value line for v2.
const RACE_INPUT: &str = "a=1";
const V1_RACE_OUTPUT: &str = "error: invalid JSON";
const V2_RACE_OUTPUT: &str = "{\"a\":\"1\"}";

/// Shared Cargo target directory: dependency crates are compiled once and
/// reused by every generated tool build. `QAT_RSI_TEST_TARGET_DIR` overrides
/// the default `target/tmp/qat-rsi-cargo-target` cache.
fn test_target_dir() -> PathBuf {
    if let Some(explicit) = std::env::var_os("QAT_RSI_TEST_TARGET_DIR") {
        if !explicit.is_empty() {
            return PathBuf::from(explicit);
        }
    }
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("qat-rsi-cargo-target")
}

fn test_build_timeout() -> Duration {
    Duration::from_secs(900)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn synthesize_compile_mount_invoke_hot_swap_and_distill_signed_skill() {
    let root = tempfile::tempdir().expect("tempdir");
    let runtime = Arc::new(QatRuntime::open(root.path().join("runtime")).expect("qat runtime"));
    let mut bus = runtime.bus.subscribe();
    let skills_dir = root.path().join("skills");

    let config = RsiEngineConfig::new()
        .with_build_target_dir(test_target_dir())
        .with_build_timeout(test_build_timeout())
        .with_skills_dir(&skills_dir)
        .with_sandbox(SandboxConfig {
            fuel: 250_000_000,
            wall_timeout_ms: 15_000,
            ..SandboxConfig::default()
        })
        .with_synthesizer(Arc::new(TemplateSynthesizer::new()));
    let engine = Arc::new(RsiEngine::with_config(runtime.clone(), config).expect("engine"));
    let denied = engine
        .synthesize_and_mount(&SynthesisRequest::new(
            TOOL,
            "Normalize JSON into compact canonical JSON with sorted object keys",
            ToolOperation::JsonNormalize,
        ))
        .await
        .expect_err("synthesize must be scope-gated");
    assert!(
        matches!(denied, qat_rsi::RsiError::ScopeDenied(_)),
        "error={denied:?}"
    );
    runtime
        .scope
        .mint(qat_core_lib::scope::MintRequest {
            subject: "qat-rsi-test".to_string(),
            cidrs: Vec::new(),
            domains: Vec::new(),
            processes: vec!["cargo".to_string()],
            binary_sha256: Vec::new(),
            operations: vec!["synthesize".to_string()],
            ttl_secs: 3600,
        })
        .expect("mint synthesize token");

    // ---- version 1: JSON normalize -> compile -> sandbox -> hot mount ------
    let v1_request = SynthesisRequest::new(
        TOOL,
        "Normalize JSON into compact canonical JSON with sorted object keys",
        ToolOperation::JsonNormalize,
    )
    .with_version("0.1.0")
    .with_example(Example::new(SAMPLE_INPUT, V1_OUTPUT));
    let v1 = engine
        .synthesize_and_mount(&v1_request)
        .await
        .expect("v1 should synthesize, compile, sandbox-test and mount");
    assert_eq!(v1.synthesis.backend, SynthesisBackend::Template);
    assert!(v1.synthesis.model.is_none());
    assert!(v1.synthesis.fallback_reason.is_none());
    assert!(!v1.mount.replaced);
    assert_eq!(v1.mount.descriptor.name, TOOL);
    assert_eq!(v1.mount.descriptor.version, "0.1.0");
    assert_eq!(v1.mount.descriptor.generation, 1);
    assert!(v1.mount.sandbox.cases >= 4);
    assert_eq!(v1.mount.sandbox.cases, v1.mount.sandbox.passed);
    assert!(v1.synthesis.source.contains("qat_helpers::normalize_json"));
    assert!(v1.synthesis.source.contains("#![no_std]"));
    assert_eq!(v1.mount.descriptor.tests_passed, v1.mount.sandbox.cases);
    assert_eq!(v1.mount.descriptor.tests_total, v1.mount.sandbox.cases);
    assert_ne!(v1.mount.descriptor.tests_total, 0);

    assert_eq!(
        engine.invoke(TOOL, SAMPLE_INPUT).expect("invoke v1"),
        V1_OUTPUT
    );
    assert_eq!(
        engine
            .invoke(TOOL, "{\"z\":1, \"a\":[{\"b\":2,\"a\":1}]}")
            .expect("invoke nested v1"),
        "{\"a\":[{\"a\":1,\"b\":2}],\"z\":1}"
    );
    assert_eq!(
        engine.invoke(TOOL, "{bad").expect("v1 error path"),
        "error: invalid JSON"
    );
    assert!(engine.invoke("no-such-tool", "x").is_err());

    // ---- live invocations racing with the hot-swap ------------------------
    let mut handles = Vec::new();
    for _ in 0..4 {
        let engine_for_task = engine.clone();
        handles.push(tokio::spawn(async move {
            let mut seen_v1 = 0usize;
            let mut seen_v2 = 0usize;
            for _ in 0..80 {
                let output = engine_for_task
                    .invoke(TOOL, RACE_INPUT)
                    .expect("invocation during hot-swap must never fail");
                if output == V1_RACE_OUTPUT {
                    seen_v1 += 1;
                } else if output == V2_RACE_OUTPUT {
                    seen_v2 += 1;
                } else {
                    panic!("unexpected output during hot-swap: {output}");
                }
                tokio::task::yield_now().await;
            }
            (seen_v1, seen_v2)
        }));
    }
    tokio::time::sleep(Duration::from_millis(5)).await;

    // ---- version 2: hot-swap the same name to key-value parsing -----------
    let v2_request = SynthesisRequest::new(
        TOOL,
        "Parse key=value lines into a compact, key-sorted JSON object",
        ToolOperation::KeyValueParse,
    )
    .with_version("0.2.0")
    .with_example(Example::new(V2_INPUT, V2_OUTPUT));
    let v2 = engine
        .synthesize_and_mount(&v2_request)
        .await
        .expect("v2 should hot-swap the live registry without restart");
    assert!(v2.mount.replaced, "second mount must replace the first");
    assert_eq!(v2.mount.descriptor.name, TOOL);
    assert_eq!(v2.mount.descriptor.version, "0.2.0");
    assert_eq!(
        v2.mount.descriptor.generation,
        v1.mount.descriptor.generation + 1
    );
    assert_ne!(
        v2.mount.descriptor.wasm_sha256,
        v1.mount.descriptor.wasm_sha256
    );
    assert_eq!(v2.mount.sandbox.cases, v2.mount.sandbox.passed);

    let mut seen_v1_total = 0usize;
    let mut seen_v2_total = 0usize;
    for handle in handles {
        let (seen_v1, seen_v2) = handle.await.expect("live invocation task");
        seen_v1_total += seen_v1;
        seen_v2_total += seen_v2;
    }
    assert_eq!(seen_v1_total + seen_v2_total, 4 * 80);
    assert!(
        seen_v1_total > 0,
        "some invocations should have been served by v1"
    );

    // New invocations immediately see v2 on the same engine, same registry.
    assert_eq!(engine.invoke(TOOL, V2_INPUT).expect("invoke v2"), V2_OUTPUT);
    assert_eq!(
        engine.invoke(TOOL, SAMPLE_INPUT).expect("v2 on JSON input"),
        "error: line 1 is missing '='"
    );
    assert_eq!(
        engine.invoke(TOOL, "bad line").expect("v2 error path"),
        "error: line 1 is missing '='"
    );
    assert_eq!(engine.tools().len(), 1);
    assert_eq!(engine.tools()[0].version, "0.2.0");

    // ---- episodic-to-procedural skill distillation ------------------------
    let episode = Episode::observed(
        "ep-json-0002",
        "Normalize structured text into canonical JSON",
        "Use the live qat-json component to turn JSON or key=value text into canonical JSON",
    )
    .with_step(EpisodeStep::observed(
        0,
        "Invoke qat-json 0.2.0 on key=value input",
        "Returned a compact, key-sorted JSON object",
    ))
    .with_step(EpisodeStep::inferred(
        1,
        "Generalize the procedure",
        "Key=value lines normalize to JSON the same way JSON input does",
    ))
    .with_outcome(
        EpisodeOutcome::Success,
        "sandbox cases and live invocations passed; v2 replaced v1 without restart",
    )
    .with_tag("rsi")
    .with_tag("json")
    .at(1_760_000_000_000_000);
    let bundle = engine
        .distill_mounted_tool(&episode, TOOL, Some(&skills_dir))
        .expect("distill mounted tool into a signed skill");
    assert_eq!(bundle.dir, skills_dir.join(TOOL));
    for file in [
        "SKILL.md",
        "tool.wasm",
        "source.rs",
        "skill.json",
        "skill.sig",
    ] {
        assert!(
            bundle.dir.join(file).is_file(),
            "skill bundle is missing {file}"
        );
    }

    let verification = bundle.verify().expect("verify signed skill bundle");
    assert!(verification.valid);
    assert_eq!(verification.skill_name, TOOL);
    assert_eq!(
        verification.public_key_hex,
        engine.skill_issuer_public_key()
    );
    assert_eq!(verification.source_evidence, EvidenceClass::Observed);
    assert_eq!(verification.procedure_evidence, EvidenceClass::Inferred);
    assert_eq!(
        bundle.manifest.tool.wasm_sha256,
        v2.mount.descriptor.wasm_sha256
    );
    bundle
        .verify_with_key(engine.skill_issuer_public_key())
        .expect("verification pinned to the engine issuer key");
    assert!(
        bundle.verify_with_key(&"00".repeat(32)).is_err(),
        "pinning a different key must fail"
    );

    let markdown = std::fs::read_to_string(bundle.dir.join("SKILL.md")).expect("SKILL.md");
    assert!(markdown.contains("ep-json-0002"));
    assert!(markdown.contains("evidence: observed"));
    assert!(markdown.contains("evidence: inferred"));
    assert!(markdown.contains("procedure evidence: `inferred`"));
    assert!(markdown.contains("`tool.wasm`"));

    let artifact = engine.registry().artifact(TOOL).expect("live artifact");
    let bundle_wasm = std::fs::read(bundle.dir.join("tool.wasm")).expect("bundle wasm");
    assert_eq!(bundle_wasm, artifact.wasm);
    assert_eq!(bundle_wasm, engine.registry().artifact(TOOL).unwrap().wasm);

    // ---- tamper detection --------------------------------------------------
    let md_path = bundle.dir.join("SKILL.md");
    let original_md = std::fs::read(&md_path).expect("read SKILL.md");
    let mut tampered_md = original_md.clone();
    tampered_md.extend_from_slice(b"\nTAMPERED PROCEDURE\n");
    std::fs::write(&md_path, &tampered_md).expect("write tampered SKILL.md");
    assert!(
        bundle.verify().is_err(),
        "editing SKILL.md must invalidate the bundle"
    );
    std::fs::write(&md_path, &original_md).expect("restore SKILL.md");
    assert!(bundle.verify().is_ok());

    let wasm_path = bundle.dir.join("tool.wasm");
    let original_wasm = std::fs::read(&wasm_path).expect("read tool.wasm");
    let mut flipped_wasm = original_wasm.clone();
    let last = flipped_wasm.len() - 1;
    flipped_wasm[last] ^= 0x01;
    std::fs::write(&wasm_path, &flipped_wasm).expect("write tampered tool.wasm");
    assert!(
        bundle.verify().is_err(),
        "editing tool.wasm must invalidate the bundle"
    );
    std::fs::write(&wasm_path, &original_wasm).expect("restore tool.wasm");
    assert!(bundle.verify().is_ok());

    // ---- ledger + bus evidence --------------------------------------------
    // Two tool mounts and one distilled skill => three SkillArtifact nodes.
    assert_eq!(
        runtime
            .count_kind(NodeKind::SkillArtifact)
            .expect("count SkillArtifact nodes"),
        3
    );
    let integrity = runtime.ledger.verify().expect("ledger verify");
    assert!(integrity.valid, "ledger integrity must hold");

    let mut topics = Vec::new();
    while let Ok(raw) = bus.try_recv() {
        let frame = qat_core_lib::mesh::decode_frame(&raw).expect("decode bus frame");
        topics.push(frame.topic);
    }
    assert_eq!(
        topics
            .iter()
            .filter(|topic| topic.as_str() == qat_rsi::TOPIC_TOOL_MOUNTED)
            .count(),
        2
    );
    assert_eq!(
        topics
            .iter()
            .filter(|topic| topic.as_str() == qat_rsi::TOPIC_SKILL_DISTILLED)
            .count(),
        1
    );
}

#[test]
fn every_template_operation_compiles_runs_and_matches_host_semantics() {
    let _root = tempfile::tempdir().expect("tempdir");
    let builder = ToolBuilder::new(test_target_dir()).with_timeout(test_build_timeout());
    let registry = HotToolRegistry::new(SandboxConfig::default()).expect("sandbox registry");
    let synthesizer = TemplateSynthesizer::new();

    let requests = vec![
        SynthesisRequest::new(
            "hex-decode",
            "Decode hexadecimal text to UTF-8",
            ToolOperation::HexDecode,
        ),
        SynthesisRequest::new(
            "hex-encode",
            "Encode UTF-8 text as lowercase hex",
            ToolOperation::HexEncode,
        ),
        SynthesisRequest::new(
            "kv-parse",
            "Parse key=value lines into canonical JSON",
            ToolOperation::KeyValueParse,
        ),
        SynthesisRequest::new(
            "json-normalize",
            "Normalize JSON into compact canonical JSON",
            ToolOperation::JsonNormalize,
        ),
        SynthesisRequest::new(
            "expr-tool",
            "Apply a custom string expression",
            ToolOperation::CustomExpression {
                expression: "concat(prefix(trim(input), \"[\"), suffix(hex_encode(reverse(trim(input))), \"]\"))"
                    .to_string(),
            },
        )
        .with_example(Example::input("  QAT  "))
        .with_example(Example::input("Mixed Case")),
        SynthesisRequest::new(
            "expr-slice-tool",
            "Apply slice, replace, lower and hex-decode expression functions",
            ToolOperation::CustomExpression {
                expression: "concat(slice(input, 0, 2), \"|\", replace(slice(input, 0, len(input)), \"a\", \"A\"), \"|\", lower(input), \"|\", hex_decode(hex_encode(\"Qat\")))"
                    .to_string(),
            },
        )
        .with_example(Example::input("banana")),
    ];

    for request in &requests {
        let outcome = synthesizer
            .synthesize_blocking(request)
            .unwrap_or_else(|error| panic!("synthesis of {} failed: {error}", request.tool_name));
        assert_eq!(outcome.backend, SynthesisBackend::Template);
        let built = builder
            .build_source(&outcome.tool_name, &outcome.version, &outcome.source)
            .unwrap_or_else(|error| {
                panic!(
                    "cargo build of {} failed: {error}\n--- source ---\n{}",
                    request.tool_name, outcome.source
                )
            });
        assert_eq!(built.wasm[..4], *b"\0asm");
        assert_eq!(built.wasm_sha256.len(), 64);
        assert_eq!(built.wasm_blake3.len(), 64);

        let cases = request.test_cases().expect("test cases");
        assert!(cases.len() >= 3, "default sandbox coverage is too thin");
        let has_error_semantics = matches!(
            request.operation,
            ToolOperation::HexDecode | ToolOperation::KeyValueParse | ToolOperation::JsonNormalize
        );
        if has_error_semantics {
            assert!(
                cases
                    .iter()
                    .any(|case| case.expected.starts_with("error: ")),
                "{} defaults should include an error path",
                request.tool_name
            );
        }
        let mount = registry
            .mount_built(&built, &cases)
            .unwrap_or_else(|error| {
                panic!("sandbox/mount of {} failed: {error}", request.tool_name)
            });
        assert_eq!(mount.sandbox.cases, cases.len());
        assert_eq!(mount.sandbox.passed, cases.len());

        for case in &cases {
            let (report, descriptor) = registry
                .invoke_report(&request.tool_name, &case.input)
                .unwrap_or_else(|error| {
                    panic!(
                        "invoke of {} with input {:?} failed: {error}",
                        request.tool_name, case.input
                    )
                });
            assert_eq!(
                report.output, case.expected,
                "{} input {:?} diverged from host reference semantics",
                request.tool_name, case.input
            );
            assert_eq!(descriptor.version, outcome.version);
            assert!(report.fuel_consumed > 0, "fuel metering must be active");
            assert!(report.fuel_consumed <= report.fuel_limit);
        }
    }

    assert_eq!(registry.len(), requests.len());
    // The custom expression tool really evaluated the generated expression.
    assert_eq!(
        registry
            .invoke("expr-tool", "  QAT  ")
            .expect("invoke expression tool"),
        "[QAT544151]"
    );
    assert_eq!(
        registry
            .invoke("expr-tool", "Mixed Case")
            .expect("invoke expression tool"),
        "[Mixed Case6573614320646578694d]"
    );
    assert_eq!(
        registry
            .invoke("expr-slice-tool", "banana")
            .expect("invoke slice expression tool"),
        "ba|bAnAnA|banana|Qat"
    );
    // And the JSON tool handles the tricky cases the host reference covers.
    assert_eq!(
        registry
            .invoke(
                "json-normalize",
                " {\n \"z\": -0.50e+2, \"a\": {\"y\": \"\\u0041\"}\n} "
            )
            .expect("invoke json tool"),
        "{\"a\":{\"y\":\"A\"},\"z\":-0.50e+2}"
    );
    assert_eq!(
        registry
            .invoke(
                "json-normalize",
                &format!("{}{}", "[".repeat(200), "]".repeat(200))
            )
            .expect("invoke json tool"),
        "error: JSON nesting too deep"
    );
}
