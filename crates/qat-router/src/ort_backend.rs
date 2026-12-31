//! ONNX Runtime environment and optional local model loading.
//!
//! Local models are strictly optional: missing files produce an `Absent`
//! status, unusable files produce a `Failed` status with the reason, and
//! neither prevents the router from being constructed (it falls back to the
//! deterministic hashing embedder and the online statistical anomaly model).
//!
//! On Windows every session is first attempted with the DirectML execution
//! provider; if DirectML registration or session creation fails the same model
//! is loaded with the CPU execution provider and the fallback is recorded in
//! [`LocalBackendReport`].

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ort::environment::Environment;
#[cfg(windows)]
use ort::ep::ExecutionProvider;
use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::{TensorElementType, ValueType};
use serde::{Deserialize, Serialize};

/// Optional embedding model file name inside `RouterConfig::local_model_dir`.
pub const EMBEDDING_MODEL_FILE: &str = "embedding.onnx";
/// Optional anomaly classifier file name.
pub const ANOMALY_MODEL_FILE: &str = "anomaly.onnx";
/// Optional Whisper encoder file name.
pub const WHISPER_ENCODER_FILE: &str = "whisper_encoder.onnx";
/// Optional Whisper decoder file name.
pub const WHISPER_DECODER_FILE: &str = "whisper_decoder.onnx";

/// Version of the `ort` binding this crate was compiled against.
pub const ORT_BINDING_VERSION: &str = "2.0.0-rc.15";
/// Version of this crate.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Human-readable runtime binding version string.
pub fn ort_version_string() -> String {
    format!(
        "ort {ORT_BINDING_VERSION} / ONNX Runtime API {}.x",
        ort::MINOR_VERSION
    )
}

/// Status for an artifact that could not even be attempted because the ONNX
/// Runtime environment is unavailable.
pub(crate) fn unavailable_status(model_dir: &Path, file: &str, error: &str) -> ModelBackendStatus {
    let path = model_dir.join(file);
    if path.is_file() {
        ModelBackendStatus::failed(file, &path, error.to_string())
    } else {
        ModelBackendStatus::absent(file, &path)
    }
}

/// Load state of one optional local artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelState {
    /// Session created successfully and available for inference.
    Loaded,
    /// The model file does not exist on disk.
    Absent,
    /// The file exists but could not be loaded or does not meet the contract.
    Failed,
}

/// Report for one optional ONNX artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelBackendStatus {
    /// File name relative to `local_model_dir`.
    pub file: String,
    /// Absolute-or-configured path that was inspected.
    pub path: PathBuf,
    /// Load state.
    pub state: ModelState,
    /// `"directml"` or `"cpu"` when loaded.
    pub execution_provider: Option<String>,
    /// Why the model was loaded on CPU instead of DirectML, when applicable.
    pub fallback_reason: Option<String>,
    /// Session input names (empty when not loaded).
    pub inputs: Vec<String>,
    /// Session output names (empty when not loaded).
    pub outputs: Vec<String>,
    /// Load or contract error (present when `Failed`).
    pub error: Option<String>,
}

impl ModelBackendStatus {
    /// True when the artifact is loaded and usable.
    pub fn is_loaded(&self) -> bool {
        self.state == ModelState::Loaded
    }

    /// True when the artifact file is absent.
    pub fn is_absent(&self) -> bool {
        self.state == ModelState::Absent
    }

    fn absent(file: &str, path: &Path) -> Self {
        Self {
            file: file.to_string(),
            path: path.to_path_buf(),
            state: ModelState::Absent,
            execution_provider: None,
            fallback_reason: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            error: None,
        }
    }

    fn failed(file: &str, path: &Path, error: String) -> Self {
        Self {
            file: file.to_string(),
            path: path.to_path_buf(),
            state: ModelState::Failed,
            execution_provider: None,
            fallback_reason: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            error: Some(error),
        }
    }
}

/// Backend availability report for the local inference stack.
///
/// Available through [`crate::HybridRouter::backend_report`]. Serializes to
/// JSON for HUD/telemetry surfaces.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalBackendReport {
    /// Directory inspected for optional models.
    pub model_dir: PathBuf,
    /// True when the ONNX Runtime environment initialised successfully.
    pub ort_runtime_available: bool,
    /// Error text when the ONNX Runtime environment failed to initialise.
    pub ort_runtime_error: Option<String>,
    /// ONNX Runtime binding/runtime version string.
    pub ort_version: String,
    /// True when the linked ONNX Runtime exposes the DirectML execution provider.
    pub directml_build_supported: bool,
    /// True when at least one session load was attempted with DirectML.
    pub directml_attempted: bool,
    /// True when at least one session was created with DirectML active.
    pub directml_active: bool,
    /// True when a model that was attempted with DirectML fell back to CPU.
    pub cpu_fallback_used: bool,
    /// First DirectML fallback reason observed.
    pub cpu_fallback_reason: Option<String>,
    /// Backend actually serving `embed`: `onnx:<file>` or `hashing-trick:blake3-384`.
    pub embedding_backend: String,
    /// Backend serving `score_log_anomaly`: `onnx:<file>` or `statistical:online-token-rarity`.
    pub anomaly_backend: String,
    /// Embedding model status.
    pub embedding: ModelBackendStatus,
    /// Anomaly model status.
    pub anomaly: ModelBackendStatus,
    /// Whisper encoder status.
    pub whisper_encoder: ModelBackendStatus,
    /// Whisper decoder status.
    pub whisper_decoder: ModelBackendStatus,
    /// True when both Whisper sessions loaded and the greedy loop is usable.
    pub whisper_available: bool,
    /// Human-readable notes collected during initialisation.
    pub notes: Vec<String>,
}

impl LocalBackendReport {
    /// True when the ONNX Runtime environment is available.
    pub fn ort_available(&self) -> bool {
        self.ort_runtime_available
    }

    /// True when the embedding model is loaded and will be used by `embed`.
    pub fn embedding_onnx_loaded(&self) -> bool {
        self.embedding.is_loaded() && self.embedding_backend.starts_with("onnx")
    }

    /// True when the anomaly model is loaded and will be used by `score_log_anomaly`.
    pub fn anomaly_onnx_loaded(&self) -> bool {
        self.anomaly.is_loaded() && self.anomaly_backend.starts_with("onnx")
    }

    /// True when both Whisper sessions are loaded.
    pub fn whisper_ready(&self) -> bool {
        self.whisper_available
    }

    /// Name of the execution provider that is actively serving at least one
    /// loaded model: `"directml"`, `"cpu"` or `"none"`.
    pub fn active_execution_provider(&self) -> &'static str {
        if self.directml_active {
            "directml"
        } else if self.embedding.is_loaded()
            || self.anomaly.is_loaded()
            || self.whisper_encoder.is_loaded()
            || self.whisper_decoder.is_loaded()
        {
            "cpu"
        } else {
            "none"
        }
    }

    /// Files of models that loaded successfully.
    pub fn loaded_models(&self) -> Vec<&str> {
        let mut loaded = Vec::new();
        for status in [
            &self.embedding,
            &self.anomaly,
            &self.whisper_encoder,
            &self.whisper_decoder,
        ] {
            if status.is_loaded() {
                loaded.push(status.file.as_str());
            }
        }
        loaded
    }
}

/// Execution-provider outcome for one loaded session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoadedProvider {
    DirectMl,
    Cpu,
}

impl LoadedProvider {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            LoadedProvider::DirectMl => "directml",
            LoadedProvider::Cpu => "cpu",
        }
    }
}

/// A session that was created successfully, plus provenance metadata.
pub(crate) struct LoadedSession {
    pub(crate) session: Session,
    pub(crate) provider: LoadedProvider,
    pub(crate) fallback_reason: Option<String>,
    pub(crate) inputs: Vec<String>,
    pub(crate) outputs: Vec<String>,
}

/// Aggregate execution-provider statistics collected while loading models.
#[derive(Debug, Clone, Default)]
pub(crate) struct ExecutionProviderStats {
    pub(crate) directml_attempted: bool,
    pub(crate) directml_active: bool,
    pub(crate) cpu_fallback_used: bool,
    pub(crate) cpu_fallback_reason: Option<String>,
}

fn record_fallback(stats: &mut ExecutionProviderStats, reason: String) {
    stats.cpu_fallback_used = true;
    if stats.cpu_fallback_reason.is_none() {
        stats.cpu_fallback_reason = Some(reason);
    }
}

/// True when the linked ONNX Runtime exposes the DirectML execution provider
/// on this platform.
pub fn directml_build_supported() -> bool {
    #[cfg(windows)]
    {
        matches!(ort::ep::DirectML::is_available(), Ok(true)) || ort::ep::directml::api().is_some()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Process-wide ONNX Runtime environment shared by every router and every
/// standalone [`crate::WhisperRecognizer`].
///
/// ONNX Runtime permits only one environment per process (an active second
/// environment fails with "only one environment is allowed per process"), so
/// initialisation happens exactly once and the handle is cloned afterwards.
static SHARED_ENVIRONMENT: OnceLock<Result<Environment, String>> = OnceLock::new();

/// Get the process-wide ONNX Runtime environment, creating it on first use.
///
/// On Linux and macOS the runtime is a separate shared library. It is opened
/// only when `model_dir` holds a model, so a machine without models or without
/// the library loses nothing but the optional local models.
pub(crate) fn create_environment(model_dir: &Path) -> Result<Environment, String> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if !has_local_model(model_dir) {
        return Err(NO_LOCAL_MODEL.to_string());
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = model_dir;
    SHARED_ENVIRONMENT
        .get_or_init(|| {
            environment_builder()?
                .with_name("qat-router")
                .with_telemetry(false)
                .build()
                .map_err(|error| format!("ONNX Runtime environment initialisation failed: {error}"))
        })
        .clone()
}

/// Reason reported on Linux and macOS when there is no model to load.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) const NO_LOCAL_MODEL: &str = "not opened, because no local model is installed";

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn has_local_model(model_dir: &Path) -> bool {
    [
        EMBEDDING_MODEL_FILE,
        ANOMALY_MODEL_FILE,
        WHISPER_ENCODER_FILE,
        WHISPER_DECODER_FILE,
    ]
    .iter()
    .any(|file| model_dir.join(file).is_file())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn environment_builder() -> Result<ort::environment::EnvironmentBuilder, String> {
    let default_library = format!(
        "{}onnxruntime{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    let library = std::env::var_os("ORT_DYLIB_PATH")
        .filter(|path| !path.is_empty())
        .map_or_else(|| PathBuf::from(default_library.as_str()), PathBuf::from);
    ort::init_from(&library).map_err(|error| {
        format!(
            "local models need ONNX Runtime 1.{} or newer; install it or set ORT_DYLIB_PATH to its {}: {error}",
            ort::MINOR_VERSION, default_library
        )
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn environment_builder() -> Result<ort::environment::EnvironmentBuilder, String> {
    Ok(ort::init())
}

fn session_io_names(session: &Session) -> (Vec<String>, Vec<String>) {
    let inputs = session
        .inputs()
        .iter()
        .map(|outlet| outlet.name().to_string())
        .collect();
    let outputs = session
        .outputs()
        .iter()
        .map(|outlet| outlet.name().to_string())
        .collect();
    (inputs, outputs)
}

fn build_cpu_session(environment: &Environment, path: &Path) -> Result<Session, String> {
    let builder = Session::builder(environment)
        .map_err(|error| format!("could not create ONNX session builder: {error}"))?;
    let mut builder = builder
        .with_intra_threads(1)
        .map_err(|error| format!("could not configure ORT intra-op threads: {error}"))?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|error| format!("could not configure ORT optimization level: {error}"))?;
    builder
        .commit_from_file(path)
        .map_err(|error| format!("CPU session load failed for `{}`: {error}", path.display()))
}

#[cfg(windows)]
fn build_directml_session(environment: &Environment, path: &Path) -> Result<Session, String> {
    let builder = Session::builder(environment)
        .map_err(|error| format!("could not create ONNX session builder: {error}"))?;
    let mut builder = builder
        .with_intra_threads(1)
        .map_err(|error| format!("could not configure ORT intra-op threads: {error}"))?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|error| format!("could not configure ORT optimization level: {error}"))?
        .with_execution_providers([ort::ep::DirectML::default().build()])
        .map_err(|error| format!("DirectML execution provider registration failed: {error}"))?;
    builder
        .commit_from_file(path)
        .map_err(|error| format!("DirectML session creation failed: {error}"))
}

/// Load one ONNX file into a session, preferring DirectML on Windows with a
/// CPU fallback.
pub(crate) fn load_session(
    environment: &Environment,
    path: &Path,
    stats: &mut ExecutionProviderStats,
) -> Result<LoadedSession, String> {
    #[cfg(windows)]
    {
        if directml_build_supported() {
            stats.directml_attempted = true;
            match build_directml_session(environment, path) {
                Ok(session) => {
                    stats.directml_active = true;
                    let (inputs, outputs) = session_io_names(&session);
                    return Ok(LoadedSession {
                        session,
                        provider: LoadedProvider::DirectMl,
                        fallback_reason: None,
                        inputs,
                        outputs,
                    });
                }
                Err(directml_error) => match build_cpu_session(environment, path) {
                    Ok(session) => {
                        record_fallback(stats, directml_error.clone());
                        let (inputs, outputs) = session_io_names(&session);
                        return Ok(LoadedSession {
                            session,
                            provider: LoadedProvider::Cpu,
                            fallback_reason: Some(directml_error),
                            inputs,
                            outputs,
                        });
                    }
                    Err(cpu_error) => {
                        return Err(format!(
                            "{directml_error}; CPU fallback also failed: {cpu_error}"
                        ));
                    }
                },
            }
        }
        record_fallback(
            stats,
            "DirectML execution provider is not present in this ONNX Runtime build".to_string(),
        );
    }

    let session = build_cpu_session(environment, path)?;
    let (inputs, outputs) = session_io_names(&session);
    Ok(LoadedSession {
        session,
        provider: LoadedProvider::Cpu,
        fallback_reason: None,
        inputs,
        outputs,
    })
}

/// Load an optional model if present.
///
/// Returns the status record and, when loaded, the session. Missing files are
/// never an error.
pub(crate) fn load_optional_model(
    environment: &Environment,
    model_dir: &Path,
    file: &str,
    stats: &mut ExecutionProviderStats,
) -> (ModelBackendStatus, Option<LoadedSession>) {
    let path = model_dir.join(file);
    if !path.is_file() {
        return (ModelBackendStatus::absent(file, &path), None);
    }
    match load_session(environment, &path, stats) {
        Ok(loaded) => {
            let status = ModelBackendStatus {
                file: file.to_string(),
                path: path.clone(),
                state: ModelState::Loaded,
                execution_provider: Some(loaded.provider.as_str().to_string()),
                fallback_reason: loaded.fallback_reason.clone(),
                inputs: loaded.inputs.clone(),
                outputs: loaded.outputs.clone(),
                error: None,
            };
            (status, Some(loaded))
        }
        Err(error) => (ModelBackendStatus::failed(file, &path, error), None),
    }
}

/// Read an optional JSON sidecar file (e.g. `embedding.meta.json`).
pub(crate) fn read_optional_json(
    dir: &Path,
    file: &str,
) -> Result<Option<serde_json::Value>, String> {
    let path = dir.join(file);
    if !path.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("could not read `{}`: {error}", path.display()))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| format!("invalid JSON in `{}`: {error}", path.display()))?;
    Ok(Some(value))
}

/// Inspect a session input's tensor element type, if it is a tensor.
pub(crate) fn input_tensor_type(session: &Session, name: &str) -> Option<TensorElementType> {
    session
        .inputs()
        .iter()
        .find(|outlet| outlet.name() == name)
        .and_then(|outlet| match outlet.dtype() {
            ValueType::Tensor { ty, .. } => Some(*ty),
            _ => None,
        })
}

/// Names of session inputs whose tensor element type is one of the integer types.
pub(crate) fn integer_input_names(session: &Session) -> Vec<String> {
    session
        .inputs()
        .iter()
        .filter(|outlet| match outlet.dtype() {
            ValueType::Tensor { ty, .. } => matches!(
                ty,
                TensorElementType::Int64
                    | TensorElementType::Int32
                    | TensorElementType::Int16
                    | TensorElementType::Int8
                    | TensorElementType::Uint8
                    | TensorElementType::Uint16
                    | TensorElementType::Uint32
                    | TensorElementType::Uint64
            ),
            _ => false,
        })
        .map(|outlet| outlet.name().to_string())
        .collect()
}

/// Names of session inputs whose tensor element type is a floating point type.
pub(crate) fn float_input_names(session: &Session) -> Vec<String> {
    session
        .inputs()
        .iter()
        .filter(|outlet| match outlet.dtype() {
            ValueType::Tensor { ty, .. } => matches!(
                ty,
                TensorElementType::Float32
                    | TensorElementType::Float64
                    | TensorElementType::Float16
                    | TensorElementType::Bfloat16
            ),
            _ => false,
        })
        .map(|outlet| outlet.name().to_string())
        .collect()
}

/// The declared tensor shape of a session input, if statically known.
pub(crate) fn input_shape(session: &Session, name: &str) -> Option<Vec<i64>> {
    session
        .inputs()
        .iter()
        .find(|outlet| outlet.name() == name)
        .and_then(|outlet| match outlet.dtype() {
            ValueType::Tensor { shape, .. } => Some(shape.to_vec()),
            _ => None,
        })
}
