//! # qat-router
//!
//! Hybrid cloud/local inference router for PROJECT QAT.
//!
//! * **Cloud leg**: a real OpenAI-compatible Chat Completions client
//!   (`reqwest`) targeting DeepSeek by default, with connectivity probing, an
//!   air-gap switch, and a deterministic local survival path.
//! * **Prompt stability**: [`prefix_digest`] hashes the stable system prefix
//!   plus canonically sorted tool declarations (BLAKE3).
//! * **Local leg**: optional ONNX Runtime sessions (`ort` 2.0.0-rc.15) for
//!   `embedding.onnx`, `anomaly.onnx`, `whisper_encoder.onnx` and
//!   `whisper_decoder.onnx`, with DirectML attempted on Windows and CPU
//!   fallback recorded in [`LocalBackendReport`]. Missing models never break
//!   construction: [`HybridRouter::embed`] falls back to a deterministic
//!   384-d hashing-trick embedder and [`HybridRouter::score_log_anomaly`] to an
//!   online statistical token-rarity model.
//! * **Whisper**: [`WhisperRecognizer`] runs real encoder/decoder ONNX
//!   sessions for a greedy token loop when the models are present and returns
//!   [`RouterError::ModelUnavailable`] when they are absent; it never invents
//!   transcripts.
//!
//! See `README.md` in this crate for the full API guide, ONNX model contracts
//! and `*.meta.json` keys.

pub mod anomaly;
pub mod cloud;
pub mod config;
pub mod embedding;
pub mod error;
mod meta;
pub mod ort_backend;
pub mod prefix;
pub mod router;
pub mod types;
pub mod whisper;

pub use anomaly::{StatisticalAnomalyModel, STATISTICAL_BACKEND, STATISTICAL_THRESHOLD};
pub use cloud::{build_cloud_request, parse_cloud_response, validate_chat_request};
pub use config::{
    default_probe_addr, endpoint_is_loopback, RouterConfig, DEFAULT_ENDPOINT,
    DEFAULT_LOCAL_MODEL_DIR, DEFAULT_MODEL, DEFAULT_PROBE_ADDR, DEFAULT_TIMEOUT_SECS,
};
pub use embedding::{
    cosine_similarity, hashing_embedding, normalize_vector, EMBEDDING_DIM, HASHING_BACKEND,
};
pub use error::RouterError;
pub use ort_backend::{
    directml_build_supported, LocalBackendReport, ModelBackendStatus, ModelState,
    ANOMALY_MODEL_FILE, EMBEDDING_MODEL_FILE, WHISPER_DECODER_FILE, WHISPER_ENCODER_FILE,
};
pub use prefix::{
    canonical_json, prefix_digest, prefix_preimage, same_prefix, sorted_tool_specs,
    stable_system_prefix, PREFIX_DIGEST_SCHEMA,
};
pub use router::{HybridRouter, LOCAL_SURVIVAL_FINISH_REASON};
pub use types::{
    AnomalyScore, ChatMessage, ChatRequest, ChatResponse, LocalReason, RouteDecision, ToolCall,
    ToolSpec, Usage,
};
pub use whisper::{
    WhisperDecoderOutput, WhisperEncoderOutput, WhisperFeatures, WhisperRecognizer,
    WhisperTranscript,
};
