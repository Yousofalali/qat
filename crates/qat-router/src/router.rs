//! The hybrid router: cloud DeepSeek client, local survival path, ONNX
//! backends, embedding, and online log anomaly scoring.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::Client;
use serde_json::Value;

use crate::anomaly::{OnnxAnomalyModel, StatisticalAnomalyModel, STATISTICAL_BACKEND};
use crate::cloud::{
    build_cloud_request, parse_cloud_response, truncate_body, validate_chat_request,
};
use crate::config::{RouterConfig, DEFAULT_LOCAL_MODEL_DIR};
use crate::embedding::{hashing_embedding, EmbeddingModel, EMBEDDING_DIM, HASHING_BACKEND};
use crate::error::RouterError;
use crate::ort_backend::{
    create_environment, directml_build_supported, load_optional_model, ort_version_string,
    unavailable_status, ExecutionProviderStats, LocalBackendReport, ModelBackendStatus, ModelState,
    ANOMALY_MODEL_FILE, CRATE_VERSION, EMBEDDING_MODEL_FILE,
};
use crate::prefix::{prefix_digest, sorted_tool_specs};
use crate::types::{AnomalyScore, ChatRequest, ChatResponse, LocalReason, RouteDecision};
use crate::whisper::{WhisperFeatures, WhisperRecognizer, WhisperTranscript};

/// Maximum characters of the last message echoed in a local survival brief.
const LOCAL_SURVIVAL_ECHO_CHARS: usize = 1200;
/// Maximum number of characters of an error body kept in `CloudStatus`.
const CLOUD_ERROR_BODY_CHARS: usize = 2048;

/// Hybrid cloud/local inference router.
///
/// Construction is resilient: missing or unusable optional ONNX artifacts and
/// an unavailable ONNX Runtime never fail `new` — the router falls back to the
/// deterministic hashing embedder and the online statistical anomaly model and
/// records the situation in [`HybridRouter::backend_report`].
pub struct HybridRouter {
    config: RouterConfig,
    client: Client,
    air_gap: AtomicBool,
    connectivity: RwLock<Option<bool>>,
    embedding: Option<EmbeddingModel>,
    embedding_backend: String,
    anomaly_onnx: Option<OnnxAnomalyModel>,
    anomaly_stat: Mutex<StatisticalAnomalyModel>,
    anomaly_backend: String,
    whisper: WhisperRecognizer,
    report: LocalBackendReport,
}

impl HybridRouter {
    /// Build a router from configuration.
    ///
    /// Initialises the ONNX Runtime environment and attempts to load
    /// `embedding.onnx`, `anomaly.onnx`, `whisper_encoder.onnx` and
    /// `whisper_decoder.onnx` from `config.local_model_dir`. Optional model
    /// failures are recorded in the backend report and never make construction
    /// fail. Only an unusable configuration (empty endpoint/model, zero
    /// timeout) or an unbuildable HTTP client returns `Err`.
    pub fn new(mut config: RouterConfig) -> Result<Self, RouterError> {
        if config.local_model_dir.as_os_str().is_empty() {
            config.local_model_dir = std::path::PathBuf::from(DEFAULT_LOCAL_MODEL_DIR);
        }
        if config.endpoint.trim().is_empty() {
            return Err(RouterError::Config(
                "endpoint must not be empty".to_string(),
            ));
        }
        if config.model.trim().is_empty() {
            return Err(RouterError::Config("model must not be empty".to_string()));
        }
        if config.timeout_secs == 0 {
            return Err(RouterError::Config(
                "timeout_secs must be greater than zero".to_string(),
            ));
        }

        let timeout = Duration::from_secs(config.timeout_secs);
        let client = Client::builder()
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(config.timeout_secs.clamp(1, 15)))
            .user_agent(format!("qat-router/{CRATE_VERSION}"))
            .build()
            .map_err(|error| {
                RouterError::Config(format!("could not build HTTP client: {error}"))
            })?;

        let model_dir = config.local_model_dir.clone();
        let mut notes: Vec<String> = Vec::new();
        let mut embedding_model: Option<EmbeddingModel> = None;
        let mut embedding_backend = HASHING_BACKEND.to_string();
        let mut anomaly_onnx: Option<OnnxAnomalyModel> = None;
        let mut anomaly_backend = STATISTICAL_BACKEND.to_string();
        let embedding_status: ModelBackendStatus;
        let anomaly_status: ModelBackendStatus;
        let mut stats = ExecutionProviderStats::default();
        let mut ort_runtime_available = false;
        let mut ort_runtime_error: Option<String> = None;
        let directml_supported = directml_build_supported();
        let whisper: WhisperRecognizer;

        match create_environment(&model_dir) {
            Ok(environment) => {
                ort_runtime_available = true;

                let (mut status, loaded) =
                    load_optional_model(&environment, &model_dir, EMBEDDING_MODEL_FILE, &mut stats);
                if let Some(loaded) = loaded {
                    match EmbeddingModel::from_session(loaded.session, &model_dir) {
                        Ok(model) => {
                            embedding_model = Some(model);
                            embedding_backend = format!("onnx:{EMBEDDING_MODEL_FILE}");
                        }
                        Err(error) => {
                            notes.push(format!(
                                "embedding.onnx loaded but rejected by the embedding contract: {error}"
                            ));
                            status.state = ModelState::Failed;
                            status.execution_provider = None;
                            status.fallback_reason = None;
                            status.error = Some(error);
                        }
                    }
                }
                embedding_status = status;

                let (mut status, loaded) =
                    load_optional_model(&environment, &model_dir, ANOMALY_MODEL_FILE, &mut stats);
                if let Some(loaded) = loaded {
                    match OnnxAnomalyModel::from_session(loaded.session, &model_dir) {
                        Ok(model) => {
                            anomaly_onnx = Some(model);
                            anomaly_backend = format!("onnx:{ANOMALY_MODEL_FILE}");
                        }
                        Err(error) => {
                            notes.push(format!(
                                "anomaly.onnx loaded but rejected by the anomaly contract: {error}"
                            ));
                            status.state = ModelState::Failed;
                            status.execution_provider = None;
                            status.fallback_reason = None;
                            status.error = Some(error);
                        }
                    }
                }
                anomaly_status = status;

                whisper =
                    WhisperRecognizer::load_with_environment(&environment, &model_dir, &mut stats);
            }
            Err(error) => {
                ort_runtime_error = Some(error.clone());
                notes.push(format!("ONNX Runtime is unavailable: {error}"));
                embedding_status = unavailable_status(&model_dir, EMBEDDING_MODEL_FILE, &error);
                anomaly_status = unavailable_status(&model_dir, ANOMALY_MODEL_FILE, &error);
                whisper = WhisperRecognizer::without_runtime(&model_dir, error);
            }
        }

        if ort_runtime_available {
            if directml_supported {
                if stats.directml_active {
                    notes.push(
                        "DirectML execution provider is active for at least one local session"
                            .to_string(),
                    );
                }
                if stats.cpu_fallback_used {
                    notes.push(format!(
                        "DirectML was attempted and fell back to CPU: {}",
                        stats
                            .cpu_fallback_reason
                            .clone()
                            .unwrap_or_else(|| "unspecified DirectML error".to_string())
                    ));
                }
            } else {
                notes.push(
                    "DirectML execution provider is not present in the linked ONNX Runtime build"
                        .to_string(),
                );
            }
            if let Some(error) = whisper.compatibility_error() {
                notes.push(format!(
                    "Whisper ONNX sessions are loaded but unsupported by the greedy loop: {error}"
                ));
            }
            if embedding_model.is_none() && anomaly_onnx.is_none() && !whisper.is_available() {
                notes.push(format!(
                    "no optional ONNX model is active in `{}`; using deterministic hashing embeddings and the online statistical anomaly model",
                    model_dir.display()
                ));
            }
        }

        let report = LocalBackendReport {
            model_dir: model_dir.clone(),
            ort_runtime_available,
            ort_runtime_error,
            ort_version: ort_version_string(),
            directml_build_supported: directml_supported,
            directml_attempted: stats.directml_attempted,
            directml_active: stats.directml_active,
            cpu_fallback_used: stats.cpu_fallback_used,
            cpu_fallback_reason: stats.cpu_fallback_reason.clone(),
            embedding_backend: embedding_backend.clone(),
            anomaly_backend: anomaly_backend.clone(),
            embedding: embedding_status,
            anomaly: anomaly_status,
            whisper_encoder: whisper.encoder_status().clone(),
            whisper_decoder: whisper.decoder_status().clone(),
            whisper_available: whisper.is_available(),
            notes,
        };

        Ok(Self {
            config,
            client,
            air_gap: AtomicBool::new(false),
            connectivity: RwLock::new(None),
            embedding: embedding_model,
            embedding_backend,
            anomaly_onnx,
            anomaly_stat: Mutex::new(StatisticalAnomalyModel::new()),
            anomaly_backend,
            whisper,
            report,
        })
    }

    /// The configuration this router was built with.
    pub fn config(&self) -> &RouterConfig {
        &self.config
    }

    /// Current routing decision.
    ///
    /// Order of precedence: air-gap switch → forced local → missing remote
    /// credentials → known-offline connectivity (after a failed probe or a
    /// transport failure) → cloud. Connectivity is optimistic until a probe or
    /// request proves otherwise, so call [`HybridRouter::refresh_connectivity`]
    /// to get a measured decision.
    pub fn route(&self) -> RouteDecision {
        if self.air_gap.load(Ordering::Acquire) {
            return RouteDecision::Local {
                reason: LocalReason::AirGap,
            };
        }
        if self.config.force_local {
            return RouteDecision::Local {
                reason: LocalReason::ForcedLocal,
            };
        }
        if !self.config.has_usable_credentials() {
            return RouteDecision::Local {
                reason: LocalReason::NoApiKey,
            };
        }
        let offline = self
            .connectivity
            .read()
            .map(|guard| matches!(*guard, Some(false)))
            .unwrap_or(false);
        if offline {
            return RouteDecision::Local {
                reason: LocalReason::Offline,
            };
        }
        RouteDecision::Cloud {
            endpoint: self.config.endpoint.clone(),
            model: self.config.model.clone(),
        }
    }

    /// Engage or release the air-gap switch.
    ///
    /// While engaged, `route` returns [`LocalReason::AirGap`], `complete`
    /// never opens a socket, and `refresh_connectivity` returns `false`
    /// without probing.
    pub fn set_air_gap(&self, enabled: bool) {
        self.air_gap.store(enabled, Ordering::Release);
    }

    /// True when the air-gap switch is engaged.
    pub fn is_air_gap(&self) -> bool {
        self.air_gap.load(Ordering::Acquire)
    }

    /// Result of the most recent connectivity probe or cloud transport
    /// outcome (`None` before the first probe).
    pub fn last_connectivity(&self) -> Option<bool> {
        self.connectivity.read().ok().and_then(|guard| *guard)
    }

    /// Probe the configured `probe_addr` with a real TCP connect and record
    /// the result for subsequent `route` calls. Returns whether the endpoint
    /// is reachable. In air-gap mode no socket is opened and `false` is
    /// returned.
    pub async fn refresh_connectivity(&self) -> bool {
        if self.air_gap.load(Ordering::Acquire) {
            return false;
        }
        let target = self.config.probe_target();
        let budget = Duration::from_secs(self.config.timeout_secs.clamp(1, 5));
        let reachable =
            match tokio::time::timeout(budget, tokio::net::TcpStream::connect(&target)).await {
                Ok(Ok(_stream)) => true,
                Ok(Err(_)) | Err(_) => false,
            };
        if let Ok(mut guard) = self.connectivity.write() {
            *guard = Some(reachable);
        }
        reachable
    }

    fn mark_connectivity(&self, reachable: bool) {
        if let Ok(mut guard) = self.connectivity.write() {
            *guard = Some(reachable);
        }
    }

    /// The local backend availability report captured at construction.
    pub fn backend_report(&self) -> LocalBackendReport {
        self.report.clone()
    }

    /// Identifier of the embedding backend in use.
    pub fn embedding_backend(&self) -> &str {
        &self.embedding_backend
    }

    /// Identifier of the anomaly backend in use.
    pub fn anomaly_backend(&self) -> &str {
        &self.anomaly_backend
    }

    /// The Whisper recognizer (loaded from the same model directory).
    pub fn whisper(&self) -> &WhisperRecognizer {
        &self.whisper
    }

    /// Convenience wrapper around [`WhisperRecognizer::transcribe`].
    pub fn transcribe(&self, features: &WhisperFeatures) -> Result<WhisperTranscript, RouterError> {
        self.whisper.transcribe(features)
    }

    /// Build the outgoing cloud request body for this router's configuration.
    /// Pure test hook; `complete` uses the same function internally.
    pub fn build_cloud_request(&self, request: &ChatRequest) -> Result<Value, RouterError> {
        let model = match request.model.as_deref() {
            Some(model) if !model.trim().is_empty() => model,
            _ => self.config.model.as_str(),
        };
        build_cloud_request(model, request)
    }

    /// Complete a chat request.
    ///
    /// If the cloud route is selected, a real OpenAI-compatible Chat
    /// Completions request is POSTed with `reqwest`. On transport failure,
    /// non-success HTTP status, or a malformed body the router switches to the
    /// local survival path and reports the mapped [`LocalReason`] in
    /// `ChatResponse::route`. Transport failures also mark connectivity
    /// offline until the next successful probe. If the local survival path
    /// cannot answer either, an error is returned.
    pub async fn complete(&self, request: ChatRequest) -> Result<ChatResponse, RouterError> {
        validate_chat_request(&request)?;
        let decision = self.route();
        match decision {
            RouteDecision::Cloud { .. } => {
                let model = match request.model.as_deref() {
                    Some(model) if !model.trim().is_empty() => model.to_string(),
                    _ => self.config.model.clone(),
                };
                match self.complete_cloud(&request, &model).await {
                    Ok(response) => Ok(response),
                    Err(error) => {
                        let reason = error
                            .cloud_local_reason()
                            .unwrap_or(LocalReason::CloudUnreachable);
                        if matches!(error, RouterError::CloudTransport(_)) {
                            self.mark_connectivity(false);
                        }
                        match self.local_survival(&request, reason) {
                            Ok(response) => Ok(response),
                            Err(local_error) => Err(RouterError::BothRoutesFailed {
                                cloud: error.to_string(),
                                local: local_error.to_string(),
                            }),
                        }
                    }
                }
            }
            RouteDecision::Local { reason } => self.local_survival(&request, reason),
        }
    }

    async fn complete_cloud(
        &self,
        request: &ChatRequest,
        model: &str,
    ) -> Result<ChatResponse, RouterError> {
        let url = self.config.chat_completions_url();
        let body = build_cloud_request(model, request)?;

        let mut builder = self
            .client
            .post(&url)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .json(&body);
        if let Some(key) = self
            .config
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|key| !key.is_empty())
        {
            builder = builder.header(AUTHORIZATION, format!("Bearer {key}"));
        }

        let response = builder
            .send()
            .await
            .map_err(|error| RouterError::CloudTransport(format!("POST {url} failed: {error}")))?;
        let status = response.status();
        let text = response.text().await.map_err(|error| {
            RouterError::CloudTransport(format!("reading response body from {url} failed: {error}"))
        })?;
        if !status.is_success() {
            return Err(RouterError::CloudStatus {
                status: status.as_u16(),
                body: truncate_body(&text, CLOUD_ERROR_BODY_CHARS),
            });
        }
        let value: Value = serde_json::from_str(&text).map_err(|error| {
            RouterError::CloudProtocol(format!("response body from {url} is not JSON: {error}"))
        })?;
        let route = RouteDecision::Cloud {
            endpoint: self.config.endpoint.clone(),
            model: model.to_string(),
        };
        parse_cloud_response(&value, route)
    }

    fn local_survival(
        &self,
        request: &ChatRequest,
        reason: LocalReason,
    ) -> Result<ChatResponse, RouterError> {
        let message = request
            .messages
            .iter()
            .rev()
            .find(|message| !message.is_system() && !message.content.trim().is_empty())
            .or_else(|| {
                request
                    .messages
                    .iter()
                    .rev()
                    .find(|message| !message.content.trim().is_empty())
            })
            .ok_or_else(|| {
                RouterError::InvalidRequest(
                    "local survival requires at least one non-empty message".to_string(),
                )
            })?;

        let digest = prefix_digest(request);
        let tools = sorted_tool_specs(request);
        let mut content = String::new();
        content.push_str("[QAT LOCAL SURVIVAL]\n");
        content.push_str(&format!(
            "The cloud route is unavailable (reason: {reason}). No remote model was contacted.\n"
        ));
        content.push_str(
            "This is a deterministic offline brief produced by the local survival path, not a language-model completion.\n\n",
        );
        content.push_str(&format!("last_message_role: {}\n", message.role));
        content.push_str("last_message:\n");
        let echoed = sanitize_brief(&message.content, LOCAL_SURVIVAL_ECHO_CHARS);
        for line in echoed.lines() {
            content.push_str("  ");
            content.push_str(line);
            content.push('\n');
        }
        content.push('\n');
        content.push_str("local_context:\n");
        content.push_str(&format!("  prefix_digest: {digest}\n"));
        content.push_str(&format!(
            "  messages: {} (leading system: {})\n",
            request.messages.len(),
            request
                .messages
                .iter()
                .take_while(|message| message.is_system())
                .count()
        ));
        if tools.is_empty() {
            content.push_str("  tools_available: none\n");
        } else {
            let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_str()).collect();
            content.push_str(&format!("  tools_available: {}\n", names.join(", ")));
        }
        content.push_str("  tool_calls_emitted: 0\n");
        content.push_str(&format!(
            "  local_backends: embedding={}; anomaly={}; whisper={}\n",
            self.embedding_backend,
            self.anomaly_backend,
            if self.whisper.is_available() {
                "available"
            } else {
                "unavailable"
            }
        ));
        content.push_str(
            "next: restore connectivity via HybridRouter::refresh_connectivity() or release the air-gap switch to resume cloud inference.\n",
        );

        Ok(ChatResponse {
            content,
            tool_calls: Vec::new(),
            finish_reason: "local_survival".to_string(),
            route: RouteDecision::Local { reason },
            usage: None,
        })
    }

    /// Embed text into a deterministic, L2-normalised 384-dimensional vector.
    ///
    /// Uses the loaded ONNX embedding model when available and valid;
    /// otherwise (or if ONNX inference fails) uses the BLAKE3 hashing-trick
    /// embedder. Never performs network I/O.
    pub fn embed(&self, text: &str) -> Result<Vec<f32>, RouterError> {
        if let Some(model) = &self.embedding {
            if let Ok(vector) = model.embed(text) {
                if vector.len() == EMBEDDING_DIM && vector.iter().all(|value| value.is_finite()) {
                    return Ok(vector);
                }
            }
        }
        Ok(hashing_embedding(text))
    }

    /// Score a log line for anomaly likelihood.
    ///
    /// Uses the loaded ONNX anomaly classifier when available; otherwise (or
    /// if ONNX inference fails) uses the online statistical token-rarity
    /// model. Statistical scoring learns lines classified as normal.
    pub fn score_log_anomaly(&self, line: &str) -> Result<AnomalyScore, RouterError> {
        if let Some(model) = &self.anomaly_onnx {
            if let Ok(score) = model.score(line) {
                return Ok(score);
            }
        }
        let mut model = self.anomaly_stat.lock().map_err(|_| {
            RouterError::Inference("statistical anomaly model lock was poisoned".to_string())
        })?;
        Ok(model.observe(line))
    }
}

fn sanitize_brief(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    for character in text.trim().chars() {
        if count >= max_chars {
            truncated = true;
            break;
        }
        if character == '\n' || character == '\t' || !character.is_control() {
            out.push(character);
            count += 1;
        }
    }
    if truncated {
        out.push('…');
    }
    out
}

/// `finish_reason` used by the deterministic local survival responder.
pub const LOCAL_SURVIVAL_FINISH_REASON: &str = "local_survival";
