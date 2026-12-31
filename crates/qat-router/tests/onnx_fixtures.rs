//! Real ONNX Runtime tests backed by tiny ONNX models generated in-memory.
//!
//! No model downloads and no network access are required. The fixtures are
//! valid ONNX protobuf graphs (Identity / OneHot) written to a temporary model
//! directory, so these tests exercise real `ort` Session loading, execution
//! provider selection, embedding inference, anomaly inference and the Whisper
//! encoder/decoder greedy loop.

use std::fs;
use std::path::Path;

use qat_router::embedding::{hashing_embedding, EMBEDDING_DIM};
use qat_router::ort_backend::ModelState;
use qat_router::{HybridRouter, RouterConfig, WhisperFeatures};
use serde_json::json;

// ---------------------------------------------------------------------------
// Minimal ONNX protobuf writer
// ---------------------------------------------------------------------------

const FLOAT: u64 = 1;
const INT64: u64 = 7;

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn field_varint(out: &mut Vec<u8>, field: u32, value: u64) {
    put_varint(out, u64::from(field) << 3);
    put_varint(out, value);
}

fn field_bytes(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    put_varint(out, (u64::from(field) << 3) | 2);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn field_text(out: &mut Vec<u8>, field: u32, text: &str) {
    field_bytes(out, field, text.as_bytes());
}

fn tensor_f32(name: &str, dims: &[i64], values: &[f32]) -> Vec<u8> {
    let expected: usize = dims.iter().map(|dim| *dim as usize).product();
    assert_eq!(expected, values.len(), "tensor fixture size mismatch");
    let mut raw = Vec::with_capacity(values.len() * 4);
    for value in values {
        raw.extend_from_slice(&value.to_le_bytes());
    }
    let mut tensor = Vec::new();
    for dim in dims {
        field_varint(&mut tensor, 1, *dim as u64);
    }
    field_varint(&mut tensor, 2, FLOAT);
    field_text(&mut tensor, 8, name);
    field_bytes(&mut tensor, 9, &raw);
    tensor
}

fn tensor_i64_scalar(name: &str, value: i64) -> Vec<u8> {
    let mut tensor = Vec::new();
    field_varint(&mut tensor, 2, INT64);
    field_text(&mut tensor, 8, name);
    field_bytes(&mut tensor, 9, &value.to_le_bytes());
    tensor
}

fn value_info(name: &str, elem_type: u64, dims: &[i64]) -> Vec<u8> {
    let mut shape = Vec::new();
    for dim in dims {
        let mut dimension = Vec::new();
        field_varint(&mut dimension, 1, *dim as u64);
        field_bytes(&mut shape, 1, &dimension);
    }
    let mut tensor_type = Vec::new();
    field_varint(&mut tensor_type, 1, elem_type);
    field_bytes(&mut tensor_type, 2, &shape);
    let mut type_proto = Vec::new();
    field_bytes(&mut type_proto, 1, &tensor_type);
    let mut info = Vec::new();
    field_text(&mut info, 1, name);
    field_bytes(&mut info, 2, &type_proto);
    info
}

fn node(op_type: &str, name: &str, inputs: &[&str], outputs: &[&str]) -> Vec<u8> {
    let mut node = Vec::new();
    for input in inputs {
        field_text(&mut node, 1, input);
    }
    for output in outputs {
        field_text(&mut node, 2, output);
    }
    field_text(&mut node, 3, name);
    field_text(&mut node, 4, op_type);
    node
}

struct GraphSpec {
    name: &'static str,
    nodes: Vec<Vec<u8>>,
    inputs: Vec<Vec<u8>>,
    outputs: Vec<Vec<u8>>,
    initializers: Vec<Vec<u8>>,
}

fn build_model(opset: u64, graph: GraphSpec) -> Vec<u8> {
    let mut graph_proto = Vec::new();
    for proto_node in &graph.nodes {
        field_bytes(&mut graph_proto, 1, proto_node);
    }
    field_text(&mut graph_proto, 2, graph.name);
    for initializer in &graph.initializers {
        field_bytes(&mut graph_proto, 5, initializer);
    }
    for input in &graph.inputs {
        field_bytes(&mut graph_proto, 11, input);
    }
    for output in &graph.outputs {
        field_bytes(&mut graph_proto, 12, output);
    }

    let mut model = Vec::new();
    field_varint(&mut model, 1, 8); // ir_version
    field_text(&mut model, 2, "qat-router-tests");
    field_bytes(&mut model, 7, &graph_proto);
    let mut opset_import = Vec::new();
    field_varint(&mut opset_import, 2, opset);
    field_bytes(&mut model, 8, &opset_import);
    model
}

fn identity_model(input: &str, output: &str, dims: &[i64]) -> Vec<u8> {
    build_model(
        13,
        GraphSpec {
            name: "identity_fixture",
            nodes: vec![node("Identity", "identity", &[input], &[output])],
            inputs: vec![value_info(input, FLOAT, dims)],
            outputs: vec![value_info(output, FLOAT, dims)],
            initializers: Vec::new(),
        },
    )
}

/// Token embedding fixture: input_ids [1, seq] -> OneHot(depth=384) ->
/// last_hidden_state [1, seq, 384] (mean-pooled by the router).
fn token_embedding_model() -> Vec<u8> {
    build_model(
        11,
        GraphSpec {
            name: "token_embedding_fixture",
            nodes: vec![node(
                "OneHot",
                "onehot",
                &["input_ids", "depth", "values"],
                &["last_hidden_state"],
            )],
            inputs: vec![value_info("input_ids", INT64, &[1, -1])],
            outputs: vec![value_info(
                "last_hidden_state",
                FLOAT,
                &[1, -1, EMBEDDING_DIM as i64],
            )],
            initializers: vec![
                tensor_i64_scalar("depth", EMBEDDING_DIM as i64),
                tensor_f32("values", &[2], &[0.0, 1.0]),
            ],
        },
    )
}

/// Whisper decoder fixture: OneHot turns each `input_ids` value into a logits
/// row favouring the same id, so greedy decoding echoes the start token.
/// `encoder_hidden_states` is declared as an unused input on purpose to prove
/// unused optional inputs do not break session loading.
fn whisper_decoder_model(vocab_size: i64) -> Vec<u8> {
    build_model(
        11,
        GraphSpec {
            name: "whisper_decoder_fixture",
            nodes: vec![node(
                "OneHot",
                "onehot",
                &["input_ids", "depth", "values"],
                &["logits"],
            )],
            inputs: vec![
                value_info("input_ids", INT64, &[1, -1]),
                value_info("encoder_hidden_states", FLOAT, &[1, 2, 2]),
            ],
            outputs: vec![value_info("logits", FLOAT, &[1, -1, vocab_size])],
            initializers: vec![
                tensor_i64_scalar("depth", vocab_size),
                tensor_f32("values", &[2], &[0.0, 5.0]),
            ],
        },
    )
}

fn write_fixture(dir: &Path, name: &str, bytes: &[u8]) {
    fs::write(dir.join(name), bytes).expect("write ONNX fixture");
}

fn test_config(model_dir: &Path) -> RouterConfig {
    RouterConfig {
        endpoint: "http://127.0.0.1:9".to_string(),
        api_key: Some("qat-test-key".to_string()),
        model: "qat-test-model".to_string(),
        local_model_dir: model_dir.to_path_buf(),
        force_local: true,
        timeout_secs: 5,
        probe_addr: "127.0.0.1:9".to_string(),
    }
}

fn assert_close(actual: f32, expected: f32, label: &str) {
    assert!(
        (actual - expected).abs() < 1e-4,
        "{label}: expected {expected}, got {actual}"
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Linux and macOS open ONNX Runtime as a separate library. Without
/// `ORT_DYLIB_PATH` there is none to test against, and the test says so
/// instead of failing.
fn runtime_missing(test: &str) -> bool {
    let dynamic = cfg!(any(target_os = "linux", target_os = "macos"));
    let missing = dynamic && std::env::var_os("ORT_DYLIB_PATH").is_none();
    if missing {
        let library = if cfg!(target_os = "macos") {
            "libonnxruntime.dylib"
        } else {
            "libonnxruntime.so"
        };
        eprintln!("SKIPPED {test}: set ORT_DYLIB_PATH to a {library} to run it");
    }
    missing
}

#[test]
fn feature_embedding_anomaly_and_whisper_sessions_execute() {
    if runtime_missing("feature_embedding_anomaly_and_whisper_sessions_execute") {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    write_fixture(
        dir.path(),
        "embedding.onnx",
        &identity_model("features", "embedding", &[1, EMBEDDING_DIM as i64]),
    );
    write_fixture(
        dir.path(),
        "anomaly.onnx",
        &identity_model("features", "score", &[1, EMBEDDING_DIM as i64]),
    );
    write_fixture(
        dir.path(),
        "whisper_encoder.onnx",
        &identity_model("input_features", "last_hidden_state", &[1, 2, 2]),
    );
    write_fixture(
        dir.path(),
        "whisper_decoder.onnx",
        &whisper_decoder_model(8),
    );
    fs::write(
        dir.path().join("anomaly.meta.json"),
        serde_json::to_vec(&json!({"activation": "sigmoid", "threshold": 0.5})).expect("json"),
    )
    .expect("write anomaly meta");
    fs::write(
        dir.path().join("whisper.meta.json"),
        serde_json::to_vec(&json!({
            "n_mels": 2,
            "n_frames": 2,
            "start_tokens": [1],
            "eos_token": 7,
            "max_decode_tokens": 2,
            "vocab_file": "whisper_vocab.json"
        }))
        .expect("json"),
    )
    .expect("write whisper meta");
    let mut vocab: Vec<String> = vec!["<|x|>".to_string(); 8];
    vocab[1] = "\u{0120}hi".to_string();
    vocab[7] = "<|endoftext|>".to_string();
    fs::write(
        dir.path().join("whisper_vocab.json"),
        serde_json::to_vec(&vocab).expect("json"),
    )
    .expect("write whisper vocab");
    if let Err(error) = fs::write(
        dir.path().join("embedding.meta.json"),
        serde_json::to_vec(&json!({"mode": "features"})).expect("json"),
    ) {
        panic!("write embedding meta: {error}");
    }

    let router = HybridRouter::new(test_config(dir.path())).expect("router construction");
    let report = router.backend_report();
    println!("backend report: {report:#?}");

    assert!(
        report.ort_runtime_available,
        "ORT should be available: {report:?}"
    );
    assert_eq!(report.embedding.state, ModelState::Loaded, "{report:?}");
    assert_eq!(report.anomaly.state, ModelState::Loaded, "{report:?}");
    assert_eq!(report.embedding_backend, "onnx:embedding.onnx");
    assert_eq!(report.anomaly_backend, "onnx:anomaly.onnx");
    assert!(report.embedding_onnx_loaded());
    assert!(report.anomaly_onnx_loaded());
    assert!(
        report.whisper_available,
        "whisper sessions should load: {report:?}"
    );
    assert!(report.whisper_ready());
    assert_eq!(report.whisper_encoder.state, ModelState::Loaded);
    assert_eq!(report.whisper_decoder.state, ModelState::Loaded);
    assert_eq!(
        report.whisper_encoder.inputs,
        vec!["input_features".to_string()]
    );
    assert_eq!(report.whisper_decoder.outputs, vec!["logits".to_string()]);
    assert!(report
        .embedding
        .inputs
        .iter()
        .any(|name| name == "features"));
    assert!(report.anomaly.outputs.iter().any(|name| name == "score"));

    if cfg!(windows) {
        assert!(report.directml_build_supported, "{report:?}");
        assert!(
            report.directml_attempted,
            "DirectML should be attempted: {report:?}"
        );
        assert!(
            report.directml_active || report.cpu_fallback_used,
            "DirectML must either be active or explicitly fall back: {report:?}"
        );
        if report.cpu_fallback_used {
            assert!(report.cpu_fallback_reason.is_some());
        }
        assert_ne!(report.active_execution_provider(), "none");
        for status in [
            &report.embedding,
            &report.anomaly,
            &report.whisper_encoder,
            &report.whisper_decoder,
        ] {
            let provider = status
                .execution_provider
                .as_deref()
                .expect("provider recorded");
            assert!(provider == "directml" || provider == "cpu", "{provider}");
        }
    } else {
        assert_eq!(report.active_execution_provider(), "cpu");
    }

    // Feature-mode ONNX embedding with an Identity graph returns the
    // normalized hashing features unchanged (proving the ONNX path ran).
    let text = "QAT hybrid routing keeps the stable prefix stable.";
    let embedded = router.embed(text).expect("onnx embed");
    let hashed = hashing_embedding(text);
    assert_eq!(embedded.len(), EMBEDDING_DIM);
    for (index, (left, right)) in embedded.iter().zip(hashed.iter()).enumerate() {
        assert_close(*left, *right, &format!("embedding[{index}]"));
    }
    let norm: f32 = embedded
        .iter()
        .map(|value| value * value)
        .sum::<f32>()
        .sqrt();
    assert!((norm - 1.0).abs() < 1e-4, "norm {norm}");

    // Anomaly Identity graph: last output value = hashing feature 383, passed
    // through the configured sigmoid.
    let line = "kernel: PANIC: corrupted stack detected in module qat_rootkit";
    let score = router.score_log_anomaly(line).expect("onnx anomaly");
    assert_eq!(score.backend, "onnx:anomaly.onnx");
    let raw = hashing_embedding(line)[EMBEDDING_DIM - 1];
    let expected = 1.0 / (1.0 + (-raw).exp());
    assert_close(score.score, expected, "anomaly score");
    assert_eq!(score.is_anomaly, score.score >= 0.5);
    assert!((0.0..=1.0).contains(&score.score));

    // Whisper: encoder Identity [1,2,2] feeds the OneHot decoder. Start token 1
    // yields argmax token 1 every step; vocab[1] is "Ġhi" -> " hi hi".
    let features = WhisperFeatures::new(vec![0.0; 4], 2, 2).expect("features");
    let encoder = router.whisper().encode(&features).expect("encoder run");
    assert_eq!(encoder.shape, vec![1, 2, 2]);
    let decoder = router
        .whisper()
        .decode(&encoder, &[1])
        .expect("decoder run");
    assert_eq!(decoder.shape, vec![1, 1, 8]);
    assert_eq!(decoder.next_token, 1);
    assert_eq!(decoder.token_logits.len(), 8);

    let transcript = router.transcribe(&features).expect("transcribe");
    assert_eq!(transcript.token_ids, vec![1, 1]);
    assert_eq!(transcript.text.as_deref(), Some(" hi hi"));
    assert_eq!(transcript.decode_steps, 2);
    assert_eq!(transcript.encoder_shape, vec![1, 2, 2]);
    assert!(!transcript.stopped_on_eos);

    // An empty-feature zero tensor still executes the same sessions.
    let transcript_zero = router
        .transcribe(&WhisperFeatures::new(vec![0.0; 4], 2, 2).expect("features"))
        .expect("second transcribe");
    assert_eq!(transcript_zero.token_ids, transcript.token_ids);

    // The public standalone constructor loads the same files in its own ORT
    // environment and produces the same tokens through the real sessions.
    let standalone = qat_router::WhisperRecognizer::new(dir.path()).expect("standalone whisper");
    assert!(
        standalone.is_available(),
        "{:?}",
        standalone.encoder_status()
    );
    assert!(standalone.has_vocab());
    let standalone_transcript = standalone
        .transcribe(&features)
        .expect("standalone transcribe");
    assert_eq!(standalone_transcript.token_ids, transcript.token_ids);
    assert_eq!(standalone_transcript.text.as_deref(), Some(" hi hi"));
}

#[test]
fn token_mode_embedding_runs_wordpiece_and_mean_pooling() {
    if runtime_missing("token_mode_embedding_runs_wordpiece_and_mean_pooling") {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    write_fixture(dir.path(), "embedding.onnx", &token_embedding_model());
    fs::write(
        dir.path().join("vocab.txt"),
        "[PAD]\n[UNK]\n[CLS]\n[SEP]\nhello\nworld\n",
    )
    .expect("write vocab");

    let router = HybridRouter::new(test_config(dir.path())).expect("router construction");
    let report = router.backend_report();
    assert_eq!(report.embedding.state, ModelState::Loaded, "{report:?}");
    assert_eq!(report.embedding_backend, "onnx:embedding.onnx");
    assert!(report.anomaly.state != ModelState::Loaded);
    assert!(report.whisper_encoder.is_absent());

    // "Hello world" -> [CLS], hello, world, [SEP] -> OneHot rows 2,4,5,3 ->
    // mean pooling gives 0.5 at indices 2,3,4,5 and 0 elsewhere.
    let vector = router.embed("Hello world").expect("token embed");
    assert_eq!(vector.len(), EMBEDDING_DIM);
    for (index, value) in vector.iter().enumerate() {
        let expected = if (2..=5).contains(&index) { 0.5 } else { 0.0 };
        assert_close(*value, expected, &format!("token embedding[{index}]"));
    }
    let norm: f32 = vector.iter().map(|value| value * value).sum::<f32>().sqrt();
    assert!((norm - 1.0).abs() < 1e-4, "norm {norm}");

    // Empty text -> [CLS], [SEP] -> mean pooling gives 0.5 at indices 2 and 3,
    // which normalises to 1/sqrt(2) there.
    let empty = router.embed("   ").expect("empty token embed");
    let normalized = 0.5f32.sqrt();
    assert_close(empty[2], normalized, "empty cls");
    assert_close(empty[3], normalized, "empty sep");
    assert_close(empty[4], 0.0, "empty hello");
    let empty_norm: f32 = empty.iter().map(|value| value * value).sum::<f32>().sqrt();
    assert!((empty_norm - 1.0).abs() < 1e-4, "empty norm {empty_norm}");

    // Determinism across repeated ONNX runs.
    let again = router.embed("Hello world").expect("token embed again");
    assert_eq!(vector, again);
}

#[test]
fn invalid_model_contract_falls_back_without_failing_construction() {
    if runtime_missing("invalid_model_contract_falls_back_without_failing_construction") {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    write_fixture(
        dir.path(),
        "embedding.onnx",
        &identity_model("features", "embedding", &[1, 8]),
    );
    fs::write(
        dir.path().join("embedding.meta.json"),
        serde_json::to_vec(&json!({"mode": "tokens", "vocab_file": "missing-vocab.txt"}))
            .expect("json"),
    )
    .expect("write meta");
    write_fixture(
        dir.path(),
        "anomaly.onnx",
        &identity_model("features", "score", &[1, 8]),
    );
    write_fixture(
        dir.path(),
        "whisper_encoder.onnx",
        &identity_model("input_features", "last_hidden_state", &[1, 2, 2]),
    );
    fs::write(
        dir.path().join("whisper.meta.json"),
        serde_json::to_vec(&json!({"n_mels": 2, "n_frames": 2})).expect("json"),
    )
    .expect("write whisper meta");

    let router = HybridRouter::new(test_config(dir.path())).expect("construction must survive");
    let report = router.backend_report();
    assert_eq!(report.embedding.state, ModelState::Failed, "{report:?}");
    let embedding_error = report.embedding.error.as_deref().expect("embedding error");
    assert!(
        embedding_error.contains("vocab") || embedding_error.contains("input_ids"),
        "{embedding_error}"
    );
    assert_eq!(report.embedding_backend, "hashing-trick:blake3-384");
    assert_eq!(report.anomaly_backend, "statistical:online-token-rarity");
    assert!(!report.whisper_available);
    assert!(report.whisper_decoder.is_absent());
    // Fallback paths remain fully functional.
    let vector = router.embed("fallback embedding").expect("fallback embed");
    assert_eq!(vector.len(), EMBEDDING_DIM);
    assert_eq!(vector, hashing_embedding("fallback embedding"));
    let score = router
        .score_log_anomaly("systemd[1]: Started Session 12 of user alice.")
        .expect("score");
    assert_eq!(score.backend, "statistical:online-token-rarity");
    let whisper_error = router
        .transcribe(&WhisperFeatures::new(vec![0.0; 4], 2, 2).expect("features"))
        .expect_err("whisper decoder is absent");
    assert!(matches!(
        whisper_error,
        qat_router::RouterError::ModelUnavailable(_)
    ));
}
