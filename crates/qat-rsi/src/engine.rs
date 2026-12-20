//! End-to-end RSI engine: synthesize -> compile -> sandbox -> hot-mount ->
//! record -> distill signed skill.
//!
//! The engine is the integration seam used by the rest of QAT. It owns a
//! [`HotToolRegistry`], a [`ToolBuilder`], the synthesis worker and the
//! Ed25519 [`SkillDistiller`], and records observed facts into the shared
//! ledger/bus from [`QatRuntime`].

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use qat_core_lib::ledger::{EvidenceClass, NodeDraft, NodeKind};
use qat_core_lib::QatRuntime;
use serde::{Deserialize, Serialize};

use crate::builder::ToolBuilder;
use crate::error::RsiError;
use crate::operations::validate_tool_name;
use crate::registry::{HotToolRegistry, MountOutcome, ToolDescriptor};
use crate::runtime::SandboxConfig;
use crate::skill::{Episode, EpisodeOutcome, SkillArtifact, SkillBundle, SkillDistiller};
use crate::synthesizer::{
    AutoSynthesizer, SynthesisOutcome, SynthesisRequest, Synthesizer, TemplateSynthesizer,
};

/// Bus topic published after a tool is mounted or hot-swapped.
pub const TOPIC_TOOL_MOUNTED: &str = "qat.rsi.tool.mounted";
/// Bus topic published after a skill bundle is distilled and signed.
pub const TOPIC_SKILL_DISTILLED: &str = "qat.rsi.skill.distilled";

/// Engine configuration. `Default` uses the sandbox defaults, a Cargo target
/// directory under `<data_dir>/rsi/cargo-target`, the default skills root, and
/// the [`AutoSynthesizer`] over the runtime router.
#[derive(Default)]
pub struct RsiEngineConfig {
    /// Sandbox limits for every invocation and sandbox test.
    pub sandbox: SandboxConfig,
    /// Shared Cargo target directory for tool builds. Defaults to
    /// `<runtime.data_dir>/rsi/cargo-target`.
    pub build_target_dir: Option<PathBuf>,
    /// Cargo build timeout override.
    pub build_timeout: Option<Duration>,
    /// Skills root. Defaults to [`SkillDistiller::default_skills_dir`].
    pub skills_dir: Option<PathBuf>,
    /// Synthesis worker override (tests pass `TemplateSynthesizer` for a
    /// deterministic, offline pipeline; production uses `AutoSynthesizer`).
    pub synthesizer: Option<Arc<dyn Synthesizer>>,
}

impl RsiEngineConfig {
    /// Default configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set sandbox limits.
    pub fn with_sandbox(mut self, sandbox: SandboxConfig) -> Self {
        self.sandbox = sandbox;
        self
    }

    /// Set the shared Cargo target directory.
    pub fn with_build_target_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.build_target_dir = Some(dir.into());
        self
    }

    /// Set the cargo build timeout.
    pub fn with_build_timeout(mut self, timeout: Duration) -> Self {
        self.build_timeout = Some(timeout);
        self
    }

    /// Set the skills root.
    pub fn with_skills_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.skills_dir = Some(dir.into());
        self
    }

    /// Set an explicit synthesis worker.
    pub fn with_synthesizer(mut self, synthesizer: Arc<dyn Synthesizer>) -> Self {
        self.synthesizer = Some(synthesizer);
        self
    }
}

/// Result of synthesize -> build -> sandbox -> mount.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthesisMountReport {
    /// The synthesis outcome whose source was actually compiled (including
    /// fallback information when the DeepSeek source could not be mounted).
    pub synthesis: SynthesisOutcome,
    /// Descriptor, replaced flag and sandbox evidence from the mount.
    pub mount: MountOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ToolMountedEvent {
    topic: String,
    tool_name: String,
    version: String,
    generation: u64,
    wasm_sha256: String,
    wasm_blake3: String,
    synthesis_backend: String,
    fallback_reason: Option<String>,
    sandbox_cases: usize,
    recorded_at_us: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SkillDistilledEvent {
    topic: String,
    skill_name: String,
    version: String,
    directory: String,
    tool_wasm_sha256: String,
    skill_md_sha256: String,
    digest_blake3: String,
    issuer_public_key: String,
    source_evidence: String,
    procedure_evidence: String,
    recorded_at_us: i64,
}

/// Stateful QAT recursive self-improvement engine.
pub struct RsiEngine {
    runtime: Arc<QatRuntime>,
    registry: Arc<HotToolRegistry>,
    builder: ToolBuilder,
    synthesizer: Arc<dyn Synthesizer>,
    distiller: SkillDistiller,
    skills_dir: PathBuf,
}

impl RsiEngine {
    /// Build an engine with default configuration.
    pub fn new(runtime: Arc<QatRuntime>) -> Result<Self, RsiError> {
        Self::with_config(runtime, RsiEngineConfig::default())
    }

    /// Build an engine with explicit configuration.
    pub fn with_config(
        runtime: Arc<QatRuntime>,
        config: RsiEngineConfig,
    ) -> Result<Self, RsiError> {
        let target_dir = config
            .build_target_dir
            .unwrap_or_else(|| runtime.data_dir.join("rsi").join("cargo-target"));
        let mut builder = ToolBuilder::new(target_dir);
        if let Some(timeout) = config.build_timeout {
            builder = builder.with_timeout(timeout);
        }
        let registry = Arc::new(HotToolRegistry::new(config.sandbox)?);
        let synthesizer: Arc<dyn Synthesizer> = match config.synthesizer {
            Some(synthesizer) => synthesizer,
            None => Arc::new(AutoSynthesizer::new(runtime.router.clone())),
        };
        let distiller = SkillDistiller::open(runtime.data_dir.join("keys"))?;
        let skills_dir = config
            .skills_dir
            .unwrap_or_else(SkillDistiller::default_skills_dir);
        Ok(Self {
            runtime,
            registry,
            builder,
            synthesizer,
            distiller,
            skills_dir,
        })
    }

    /// The shared QAT runtime (ledger, scope, router, bus).
    pub fn runtime(&self) -> &Arc<QatRuntime> {
        &self.runtime
    }

    /// The live hot-swap tool registry.
    pub fn registry(&self) -> &Arc<HotToolRegistry> {
        &self.registry
    }

    /// The Cargo build pipeline.
    pub fn builder(&self) -> &ToolBuilder {
        &self.builder
    }

    /// The active synthesis worker.
    pub fn synthesizer(&self) -> &Arc<dyn Synthesizer> {
        &self.synthesizer
    }

    /// Root directory for distilled skills.
    pub fn skills_dir(&self) -> &Path {
        &self.skills_dir
    }

    /// Hex Ed25519 public key that signs this engine's skill bundles.
    pub fn skill_issuer_public_key(&self) -> &str {
        self.distiller.public_key_hex()
    }

    /// Synthesize source only (no build, no mount).
    pub async fn synthesize(
        &self,
        request: &SynthesisRequest,
    ) -> Result<SynthesisOutcome, RsiError> {
        request.validate()?;
        self.synthesizer.synthesize(request).await
    }

    /// Synthesize, compile, sandbox-test and hot-mount a tool.
    ///
    /// If the DeepSeek worker produced source that fails compilation or the
    /// sandbox and the operation is template-supported, the deterministic
    /// template source is tried once more; the returned
    /// [`SynthesisOutcome::fallback_reason`] records exactly what happened.
    /// A tool is never mounted on a build or sandbox failure.
    pub async fn synthesize_and_mount(
        &self,
        request: &SynthesisRequest,
    ) -> Result<SynthesisMountReport, RsiError> {
        request.validate()?;
        self.runtime
            .authorize(
                "synthesize",
                qat_core_lib::scope::ScopeTarget::Process("cargo".to_string()),
            )
            .map_err(|error| RsiError::ScopeDenied(error.to_string()))?;
        let mut outcome = self.synthesize(request).await?;
        let mut attempt = self.build_and_mount(request, &outcome).await;
        if attempt.is_err() && outcome.backend == crate::synthesizer::SynthesisBackend::DeepSeek {
            if let Err(primary_error) = &attempt {
                if TemplateSynthesizer::supports(&request.operation) {
                    let template = TemplateSynthesizer::new();
                    let mut fallback = template.synthesize_blocking(request)?;
                    fallback.fallback_reason = Some(format!(
                        "DeepSeek source failed build/sandbox verification: {primary_error}"
                    ));
                    fallback.notes.push(
                        "deterministic template fallback used after DeepSeek verification failed"
                            .to_string(),
                    );
                    let retry = self.build_and_mount(request, &fallback).await;
                    match retry {
                        Ok(report) => {
                            outcome = fallback;
                            attempt = Ok(report);
                        }
                        Err(template_error) => {
                            return Err(RsiError::Synthesis(format!(
                                "DeepSeek source failed ({primary_error}); template fallback also failed ({template_error})"
                            )));
                        }
                    }
                }
            }
        }
        let mut mount = attempt?;
        self.record_mounted_tool(&outcome, &mount)?;
        mount.synthesis = outcome;
        Ok(mount)
    }

    async fn build_and_mount(
        &self,
        request: &SynthesisRequest,
        outcome: &SynthesisOutcome,
    ) -> Result<SynthesisMountReport, RsiError> {
        let builder = self.builder.clone();
        let registry = self.registry.clone();
        let request = request.clone();
        let build_outcome = outcome.clone();
        let mount = tokio::task::spawn_blocking(move || -> Result<MountOutcome, RsiError> {
            let built = builder.build_source(
                &build_outcome.tool_name,
                &build_outcome.version,
                &build_outcome.source,
            )?;
            let cases = request.test_cases()?;
            let mount = registry.mount_built(&built, &cases)?;
            Ok(mount)
        })
        .await
        .map_err(|join_error| {
            RsiError::Build(format!(
                "tool build task failed to join (panicked or cancelled): {join_error}"
            ))
        })??;
        Ok(SynthesisMountReport {
            synthesis: outcome.clone(),
            mount,
        })
    }

    fn record_mounted_tool(
        &self,
        outcome: &SynthesisOutcome,
        report: &SynthesisMountReport,
    ) -> Result<(), RsiError> {
        let descriptor = &report.mount.descriptor;
        let backend = match outcome.backend {
            crate::synthesizer::SynthesisBackend::DeepSeek => "deepseek",
            crate::synthesizer::SynthesisBackend::Template => "template",
        };
        let draft = NodeDraft::new(
            NodeKind::SkillArtifact,
            format!("tool:{}@{}", descriptor.name, descriptor.version),
            EvidenceClass::Observed,
        )
        .attribute("origin", "qat-rsi.synthesized-tool")
        .attribute("tool_name", descriptor.name.clone())
        .attribute("version", descriptor.version.clone())
        .attribute("generation", descriptor.generation)
        .attribute("wasm_sha256", descriptor.wasm_sha256.clone())
        .attribute("wasm_blake3", descriptor.wasm_blake3.clone())
        .attribute("source_sha256", descriptor.source_sha256.clone())
        .attribute("synthesis_backend", backend)
        .attribute("sandbox_cases", report.mount.sandbox.cases as u64)
        .attribute("sandbox_passed", report.mount.sandbox.passed as u64)
        .attribute(
            "fallback_reason",
            outcome.fallback_reason.clone().unwrap_or_default(),
        );
        self.runtime
            .append_node(draft)
            .map_err(|error| RsiError::Ledger(error.to_string()))?;
        let event = ToolMountedEvent {
            topic: TOPIC_TOOL_MOUNTED.to_string(),
            tool_name: descriptor.name.clone(),
            version: descriptor.version.clone(),
            generation: descriptor.generation,
            wasm_sha256: descriptor.wasm_sha256.clone(),
            wasm_blake3: descriptor.wasm_blake3.clone(),
            synthesis_backend: backend.to_string(),
            fallback_reason: outcome.fallback_reason.clone(),
            sandbox_cases: report.mount.sandbox.cases,
            recorded_at_us: crate::util::now_us(),
        };
        self.runtime
            .record_event(TOPIC_TOOL_MOUNTED, &event)
            .map_err(|error| RsiError::Bus(error.to_string()))?;
        Ok(())
    }

    /// Invoke a mounted tool by name.
    pub fn invoke(&self, tool_name: &str, input: &str) -> Result<String, RsiError> {
        self.registry.invoke(tool_name, input)
    }

    /// Invoke a mounted tool by name and return the full report + descriptor.
    pub fn invoke_report(
        &self,
        tool_name: &str,
        input: &str,
    ) -> Result<(crate::runtime::InvocationReport, ToolDescriptor), RsiError> {
        self.registry.invoke_report(tool_name, input)
    }

    /// Descriptors of all mounted tools.
    pub fn tools(&self) -> Vec<ToolDescriptor> {
        self.registry.list()
    }

    /// Unmount a tool by name.
    pub fn unmount(&self, tool_name: &str) -> Result<ToolDescriptor, RsiError> {
        validate_tool_name(tool_name)?;
        self.registry.unmount(tool_name)
    }

    /// Distill an episode plus artifact into a signed skill bundle, record the
    /// observed SkillArtifact node and publish `qat.rsi.skill.distilled`.
    ///
    /// `output_dir` overrides the engine's skills root for this call.
    pub fn distill_skill(
        &self,
        episode: &Episode,
        artifact: &SkillArtifact,
        output_dir: Option<&Path>,
    ) -> Result<SkillBundle, RsiError> {
        let dir = output_dir.unwrap_or(&self.skills_dir);
        let bundle = self.distiller.distill(episode, artifact, Some(dir))?;
        let manifest = &bundle.manifest;
        let draft = NodeDraft::new(
            NodeKind::SkillArtifact,
            format!("skill:{}@{}", manifest.skill_name, manifest.version),
            EvidenceClass::Observed,
        )
        .attribute("origin", "qat-rsi.skill-distilled")
        .attribute("skill_name", manifest.skill_name.clone())
        .attribute("version", manifest.version.clone())
        .attribute("directory", bundle.dir.to_string_lossy().to_string())
        .attribute("tool_wasm_sha256", manifest.tool.wasm_sha256.clone())
        .attribute("wasm_blake3", manifest.tool.wasm_blake3.clone())
        .attribute("skill_md_sha256", manifest.files.skill_md_sha256.clone())
        .attribute("digest_blake3", bundle.signature.digest_blake3.clone())
        .attribute("issuer_public_key", manifest.issuer_public_key.clone())
        .attribute("source_evidence", manifest.source_evidence.as_str())
        .attribute("procedure_evidence", manifest.procedure_evidence.as_str())
        .attribute("episode_id", manifest.episode.id.clone())
        .attribute("outcome", manifest.episode.outcome.as_str())
        .attribute("steps", manifest.episode.steps.len() as u64)
        .attribute("signature_verified", true);
        self.runtime
            .append_node(draft)
            .map_err(|error| RsiError::Ledger(error.to_string()))?;
        let event = SkillDistilledEvent {
            topic: TOPIC_SKILL_DISTILLED.to_string(),
            skill_name: manifest.skill_name.clone(),
            version: manifest.version.clone(),
            directory: bundle.dir.to_string_lossy().to_string(),
            tool_wasm_sha256: manifest.tool.wasm_sha256.clone(),
            skill_md_sha256: manifest.files.skill_md_sha256.clone(),
            digest_blake3: bundle.signature.digest_blake3.clone(),
            issuer_public_key: manifest.issuer_public_key.clone(),
            source_evidence: manifest.source_evidence.as_str().to_string(),
            procedure_evidence: manifest.procedure_evidence.as_str().to_string(),
            recorded_at_us: crate::util::now_us(),
        };
        self.runtime
            .record_event(TOPIC_SKILL_DISTILLED, &event)
            .map_err(|error| RsiError::Bus(error.to_string()))?;
        Ok(bundle)
    }

    /// Distill the currently mounted version of `tool_name` using its exact
    /// component bytes, source and sandbox history.
    pub fn distill_mounted_tool(
        &self,
        episode: &Episode,
        tool_name: &str,
        output_dir: Option<&Path>,
    ) -> Result<SkillBundle, RsiError> {
        let artifact = self.registry.artifact(tool_name)?;
        self.distill_skill(episode, &artifact, output_dir)
    }

    /// Convenience wrapper: build an observed episode from a mounted tool's
    /// provenance and distill it. Intended for quick adjudicated captures; the
    /// caller should normally supply its own episodic steps.
    pub fn distill_episode_from_mount(
        &self,
        tool_name: &str,
        episode_id: &str,
        output_dir: Option<&Path>,
    ) -> Result<SkillBundle, RsiError> {
        let descriptor = self
            .registry
            .descriptor(tool_name)
            .ok_or_else(|| RsiError::UnknownTool(tool_name.to_string()))?;
        let episode = Episode::observed(
            episode_id,
            format!("Use the {tool_name} tool"),
            format!(
                "Run the verified `{tool_name}` component (version {}) on the task input and trust only its deterministic output.",
                descriptor.version
            ),
        )
        .with_step(crate::skill::EpisodeStep::observed(
            0,
            format!("Mount `{tool_name}` version {}", descriptor.version),
            format!(
                "{} sandbox cases passed; generation {}; wasm sha256 {}",
                descriptor.tests_passed, descriptor.generation, descriptor.wasm_sha256
            ),
        ))
        .with_outcome(EpisodeOutcome::Success, "tool mounted after sandbox verification");
        self.distill_mounted_tool(&episode, tool_name, output_dir)
    }
}
