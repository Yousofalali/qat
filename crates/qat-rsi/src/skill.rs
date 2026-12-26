//! Episodic-to-procedural skill distillation.
//!
//! An [`Episode`] (goal, ordered steps, outcome, evidence classes) plus the
//! verified Wasm artifact of a mounted tool is distilled into an Ed25519-signed
//! skill bundle:
//!
//! ```text
//! <skills_root>/<skill-name>/
//!   SKILL.md        human-readable procedure + provenance
//!   tool.wasm       the exact verified component bytes
//!   source.rs       generated Rust source (when available)
//!   skill.json      canonical manifest + Ed25519 signature block
//!   skill.sig       hex signature (duplicated for simple tooling)
//! ```
//!
//! The signature covers the BLAKE3 digest of the canonical JSON manifest
//! (sorted keys, no insignificant whitespace). Verification re-derives the
//! manifest digest and every file hash, so editing any field, the procedure,
//! the component, or the source is detected.
//!
//! Default skills root: `QAT_RSI_SKILLS_DIR` if set, else `<QAT_HOME>/skills`
//! when `QAT_HOME` is set, else `~/.agents/skills`. Tests pass an explicit
//! directory to [`SkillDistiller::distill`].

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};

use qat_core_lib::ledger::EvidenceClass;

use crate::error::RsiError;
use crate::operations::{validate_tool_name, validate_version, TestCase};
use crate::util::{blake3_hex, canonical_json, now_us, sha256_hex};

/// Manifest schema identifier.
pub const SKILL_SCHEMA: &str = "qat.skill.v1";
/// Human-readable skill procedure file.
pub const SKILL_MD_FILE: &str = "SKILL.md";
/// Verified Wasm component file.
pub const TOOL_WASM_FILE: &str = "tool.wasm";
/// Signed manifest file.
pub const SKILL_JSON_FILE: &str = "skill.json";
/// Raw hex signature file.
pub const SKILL_SIG_FILE: &str = "skill.sig";
/// Generated Rust source file, written when the artifact carries source.
pub const SOURCE_FILE: &str = "source.rs";
/// Key file inside the key directory.
pub const SKILL_KEY_FILE: &str = "rsi-skills.ed25519";
/// Generator identifier written into every manifest.
pub const SKILL_GENERATOR: &str = "qat-rsi.skill-distiller/1.0.0";
/// Signature algorithm identifier.
pub const SIGNATURE_ALGORITHM: &str = "ed25519";

/// Terminal status of an episode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpisodeOutcome {
    /// The episode achieved its goal.
    Success,
    /// The episode did not achieve its goal.
    Failure,
    /// Some steps succeeded but the goal was only partially met.
    Partial,
}

impl EpisodeOutcome {
    /// Stable lowercase name.
    pub fn as_str(&self) -> &'static str {
        match self {
            EpisodeOutcome::Success => "success",
            EpisodeOutcome::Failure => "failure",
            EpisodeOutcome::Partial => "partial",
        }
    }
}

/// One observed or inferred step of an episode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeStep {
    /// Zero-based step index.
    pub index: u32,
    /// What the agent did.
    pub action: String,
    /// What was observed as a result.
    pub observation: String,
    /// `Observed` for a direct tool/observation result; `Inferred` for model
    /// interpretation that was not directly observed.
    pub evidence: EvidenceClass,
}

impl EpisodeStep {
    /// A step whose result was directly observed.
    pub fn observed(index: u32, action: impl Into<String>, observation: impl Into<String>) -> Self {
        Self {
            index,
            action: action.into(),
            observation: observation.into(),
            evidence: EvidenceClass::Observed,
        }
    }

    /// A step whose result is an inference layered on observations.
    pub fn inferred(index: u32, action: impl Into<String>, observation: impl Into<String>) -> Self {
        Self {
            index,
            action: action.into(),
            observation: observation.into(),
            evidence: EvidenceClass::Inferred,
        }
    }
}

/// An episodic memory: what was attempted, how, and with what result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Episode {
    /// Caller-assigned unique episode id.
    pub id: String,
    /// Short title (used as the skill description).
    pub title: String,
    /// What the episode set out to achieve.
    pub goal: String,
    /// Ordered steps.
    pub steps: Vec<EpisodeStep>,
    /// Terminal outcome.
    pub outcome: EpisodeOutcome,
    /// Free-form notes about the outcome.
    pub outcome_notes: String,
    /// Evidence class of the episode record itself: `Observed` when the steps
    /// and outcome were directly observed, `Inferred` when reconstructed.
    pub evidence: EvidenceClass,
    /// Creation time, microseconds since the Unix epoch. `0` means "use now".
    pub created_at_us: i64,
    /// Free-form tags preserved in `skill.json`.
    pub tags: Vec<String>,
}

impl Episode {
    /// Start an observed episode (no steps yet).
    pub fn observed(
        id: impl Into<String>,
        title: impl Into<String>,
        goal: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            goal: goal.into(),
            steps: Vec::new(),
            outcome: EpisodeOutcome::Success,
            outcome_notes: String::new(),
            evidence: EvidenceClass::Observed,
            created_at_us: 0,
            tags: Vec::new(),
        }
    }

    /// Append a step.
    pub fn with_step(mut self, step: EpisodeStep) -> Self {
        self.steps.push(step);
        self
    }

    /// Set the outcome and notes.
    pub fn with_outcome(mut self, outcome: EpisodeOutcome, notes: impl Into<String>) -> Self {
        self.outcome = outcome;
        self.outcome_notes = notes.into();
        self
    }

    /// Set the creation timestamp (microseconds since the Unix epoch).
    pub fn at(mut self, created_at_us: i64) -> Self {
        self.created_at_us = created_at_us;
        self
    }

    /// Attach a tag.
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.push(tag.into());
        self
    }

    fn validate(&self) -> Result<(), RsiError> {
        if self.id.trim().is_empty() {
            return Err(RsiError::Skill("episode id must not be empty".to_string()));
        }
        if self.title.trim().is_empty() {
            return Err(RsiError::Skill(
                "episode title must not be empty".to_string(),
            ));
        }
        if self.goal.trim().is_empty() {
            return Err(RsiError::Skill(
                "episode goal must not be empty".to_string(),
            ));
        }
        if self.steps.is_empty() {
            return Err(RsiError::Skill(
                "episode must contain at least one step to distill a procedure".to_string(),
            ));
        }
        for (position, step) in self.steps.iter().enumerate() {
            if step.action.trim().is_empty() {
                return Err(RsiError::Skill(format!(
                    "episode step at position {position} has an empty action"
                )));
            }
        }
        Ok(())
    }
}

/// The verified tool artifact that is distilled together with the episode.
#[derive(Debug, Clone)]
pub struct SkillArtifact {
    /// Tool name; also the skill directory name.
    pub tool_name: String,
    /// Tool version string.
    pub version: String,
    /// Compiled Wasm component bytes (must be a `\0asm` binary).
    pub wasm: Vec<u8>,
    /// Generated Rust source, when available.
    pub source: Option<String>,
    /// Sandbox test cases that were verified before mount.
    pub test_cases: Vec<TestCase>,
}

/// Tool provenance recorded in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillToolInfo {
    /// Tool name.
    pub name: String,
    /// Tool version.
    pub version: String,
    /// Component filename relative to the skill directory.
    pub wasm_file: String,
    /// SHA-256 of the component.
    pub wasm_sha256: String,
    /// BLAKE3 of the component.
    pub wasm_blake3: String,
    /// Component size in bytes.
    pub wasm_bytes: usize,
    /// Number of sandbox cases that passed before mount.
    pub sandbox_cases: usize,
}

/// File digests bound by the signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFiles {
    /// SHA-256 of `SKILL.md`.
    pub skill_md_sha256: String,
    /// SHA-256 of `tool.wasm` (duplicates `tool.wasm_sha256`).
    pub tool_wasm_sha256: String,
    /// SHA-256 of `source.rs` when the source is included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
}

/// The signed content of `skill.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillManifest {
    /// Schema id (`qat.skill.v1`).
    pub schema: String,
    /// Skill / tool name (directory name).
    pub skill_name: String,
    /// Human-readable description (episode title).
    pub description: String,
    /// Tool version.
    pub version: String,
    /// Full episodic source, including ordered steps and outcome.
    pub episode: Episode,
    /// Evidence class of the episode itself.
    pub source_evidence: EvidenceClass,
    /// Evidence class of the distilled procedure: always `Inferred`, because
    /// a procedure generalized from episodes is an inference, not an
    /// observation.
    pub procedure_evidence: EvidenceClass,
    /// Tool artifact provenance.
    pub tool: SkillToolInfo,
    /// File digests.
    pub files: SkillFiles,
    /// Creation time, microseconds since the Unix epoch.
    pub created_at_us: i64,
    /// Generator identifier.
    pub generator: String,
    /// Hex Ed25519 public key that verifies the signature.
    pub issuer_public_key: String,
}

/// Ed25519 signature over the BLAKE3 digest of the canonical manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSignature {
    /// Signature algorithm (`ed25519`).
    pub algorithm: String,
    /// Hex Ed25519 signature (64 bytes) over `digest_blake3` bytes.
    pub signature: String,
    /// Hex BLAKE3 digest of the canonical manifest preimage.
    pub digest_blake3: String,
    /// Hex SHA-256 digest of the canonical manifest preimage (provenance).
    pub digest_sha256: String,
}

/// The on-disk content of `skill.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSkillDocument {
    /// Signed manifest.
    pub manifest: SkillManifest,
    /// Detached signature block.
    pub signature: SkillSignature,
}

/// A skill bundle that was written and verified.
#[derive(Debug, Clone)]
pub struct SkillBundle {
    /// Skill directory (`<skills_root>/<skill-name>`).
    pub dir: PathBuf,
    /// Signed manifest.
    pub manifest: SkillManifest,
    /// Signature block.
    pub signature: SkillSignature,
}

impl SkillBundle {
    /// Re-verify the on-disk bundle (hashes + Ed25519 signature).
    pub fn verify(&self) -> Result<SkillVerification, RsiError> {
        verify_skill_bundle(&self.dir)
    }

    /// Re-verify and additionally pin the issuer key.
    pub fn verify_with_key(
        &self,
        expected_public_key_hex: &str,
    ) -> Result<SkillVerification, RsiError> {
        verify_skill_bundle_with_key(&self.dir, expected_public_key_hex)
    }

    /// Path of the human-readable procedure.
    pub fn skill_md_path(&self) -> PathBuf {
        self.dir.join(SKILL_MD_FILE)
    }

    /// Path of the component.
    pub fn tool_wasm_path(&self) -> PathBuf {
        self.dir.join(TOOL_WASM_FILE)
    }

    /// Path of the signed manifest.
    pub fn skill_json_path(&self) -> PathBuf {
        self.dir.join(SKILL_JSON_FILE)
    }
}

/// Result of a successful verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillVerification {
    /// Skill name from the verified manifest.
    pub skill_name: String,
    /// Always `true` when returned; verification failures are errors.
    pub valid: bool,
    /// Issuer Ed25519 public key (hex).
    pub public_key_hex: String,
    /// Verified component SHA-256.
    pub tool_wasm_sha256: String,
    /// Verified component BLAKE3.
    pub tool_wasm_blake3: String,
    /// Verified `SKILL.md` SHA-256.
    pub skill_md_sha256: String,
    /// Verified canonical-manifest BLAKE3 digest.
    pub digest_blake3: String,
    /// Evidence class of the source episode.
    pub source_evidence: EvidenceClass,
    /// Evidence class of the distilled procedure (`inferred`).
    pub procedure_evidence: EvidenceClass,
    /// Number of bundle files whose hashes were checked.
    pub files_checked: usize,
}

/// Ed25519 signer and distiller for skill bundles.
pub struct SkillDistiller {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    public_key_hex: String,
}

impl SkillDistiller {
    /// Load the skill signing key from `key_dir/rsi-skills.ed25519`, creating
    /// it on first use. A corrupt key file is reported, never silently
    /// replaced.
    pub fn open(key_dir: impl AsRef<Path>) -> Result<Self, RsiError> {
        let key_dir = key_dir.as_ref();
        fs::create_dir_all(key_dir)?;
        let path = key_dir.join(SKILL_KEY_FILE);
        let mut last_error: Option<RsiError> = None;
        for attempt in 0..20u32 {
            match fs::read_to_string(&path) {
                Ok(text) => {
                    qat_ledger::refuse_insecure_key_file(&path).map_err(RsiError::Skill)?;
                    match parse_signing_key(&text) {
                        Ok(key) => return Ok(Self::from_signing_key(key)),
                        Err(error) => last_error = Some(error),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    if let Some(key) = try_create_key(&path)? {
                        return Ok(Self::from_signing_key(key));
                    }
                }
                Err(error) => return Err(RsiError::Io(error)),
            }
            if attempt < 19 {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        Err(last_error.unwrap_or_else(|| {
            RsiError::Crypto(format!(
                "skill signing key at {} could not be initialized",
                path.display()
            ))
        }))
    }

    /// Build a distiller from an existing Ed25519 signing key.
    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let verifying_key = signing_key.verifying_key();
        let public_key_hex = hex::encode(verifying_key.to_bytes());
        Self {
            signing_key,
            verifying_key,
            public_key_hex,
        }
    }

    /// Generate an in-memory signing key (tests and ephemeral use).
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_signing_key(SigningKey::from_bytes(&seed))
    }

    /// Hex Ed25519 public key of this distiller.
    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    /// The verifying key for this distiller.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Default skills root: `QAT_RSI_SKILLS_DIR`, else `<QAT_HOME>/skills`,
    /// else `~/.agents/skills`.
    pub fn default_skills_dir() -> PathBuf {
        if let Some(explicit) = std::env::var_os("QAT_RSI_SKILLS_DIR") {
            if !explicit.is_empty() {
                return PathBuf::from(explicit);
            }
        }
        if let Some(qat_home) = std::env::var_os("QAT_HOME") {
            if !qat_home.is_empty() {
                return PathBuf::from(qat_home).join("skills");
            }
        }
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        home.join(".agents").join("skills")
    }

    /// Distill `episode` + `artifact` into a signed skill directory.
    ///
    /// `output_dir` is the skills root; `None` uses [`Self::default_skills_dir`].
    /// The bundle is written into a staging directory first, then published by
    /// directory rename so readers never observe a partial bundle.
    pub fn distill(
        &self,
        episode: &Episode,
        artifact: &SkillArtifact,
        output_dir: Option<&Path>,
    ) -> Result<SkillBundle, RsiError> {
        episode.validate()?;
        validate_tool_name(&artifact.tool_name)?;
        validate_version(&artifact.version)?;
        if artifact.wasm.len() < 8 || &artifact.wasm[..4] != b"\0asm" {
            return Err(RsiError::Skill(format!(
                "artifact for `{}` is not a WebAssembly binary",
                artifact.tool_name
            )));
        }
        if artifact
            .source
            .as_deref()
            .is_some_and(|source| source.trim().is_empty())
        {
            return Err(RsiError::Skill(
                "artifact source is present but empty".to_string(),
            ));
        }

        let skills_root = match output_dir {
            Some(dir) => dir.to_path_buf(),
            None => Self::default_skills_dir(),
        };
        fs::create_dir_all(&skills_root)?;

        let skill_name = artifact.tool_name.clone();
        let wasm_sha256 = sha256_hex(&artifact.wasm);
        let wasm_blake3 = blake3_hex(&artifact.wasm);
        let source_sha256 = artifact
            .source
            .as_deref()
            .map(|source| sha256_hex(source.as_bytes()));

        let mut manifest = SkillManifest {
            schema: SKILL_SCHEMA.to_string(),
            skill_name: skill_name.clone(),
            description: episode.title.trim().to_string(),
            version: artifact.version.clone(),
            episode: episode.clone(),
            source_evidence: episode.evidence,
            procedure_evidence: EvidenceClass::Inferred,
            tool: SkillToolInfo {
                name: artifact.tool_name.clone(),
                version: artifact.version.clone(),
                wasm_file: TOOL_WASM_FILE.to_string(),
                wasm_sha256: wasm_sha256.clone(),
                wasm_blake3: wasm_blake3.clone(),
                wasm_bytes: artifact.wasm.len(),
                sandbox_cases: artifact.test_cases.len(),
            },
            files: SkillFiles {
                skill_md_sha256: String::new(),
                tool_wasm_sha256: wasm_sha256,
                source_sha256,
            },
            created_at_us: if episode.created_at_us > 0 {
                episode.created_at_us
            } else {
                now_us()
            },
            generator: SKILL_GENERATOR.to_string(),
            issuer_public_key: self.public_key_hex.clone(),
        };

        let skill_md = render_skill_markdown(&manifest);
        manifest.files.skill_md_sha256 = sha256_hex(skill_md.as_bytes());
        let signature = self.sign_manifest(&manifest)?;

        let document = SignedSkillDocument {
            manifest: manifest.clone(),
            signature: signature.clone(),
        };
        let skill_json = serde_json::to_string_pretty(&document)?;
        let skill_sig_text = format!("{}\n", signature.signature);

        // Stage all files under a sibling directory, then swap into place.
        let staging = skills_root.join(format!(".staging-{skill_name}-{}", uuid::Uuid::new_v4()));
        let writing = (|| -> Result<(), RsiError> {
            fs::create_dir_all(&staging)?;
            fs::write(staging.join(SKILL_MD_FILE), skill_md.as_bytes())?;
            fs::write(staging.join(TOOL_WASM_FILE), &artifact.wasm)?;
            if let Some(source) = artifact.source.as_deref() {
                fs::write(staging.join(SOURCE_FILE), source.as_bytes())?;
            }
            fs::write(staging.join(SKILL_JSON_FILE), skill_json.as_bytes())?;
            fs::write(staging.join(SKILL_SIG_FILE), skill_sig_text.as_bytes())?;
            Ok(())
        })();
        if let Err(error) = writing {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }

        let final_dir = skills_root.join(&skill_name);
        let backup = skills_root.join(format!(".backup-{skill_name}-{}", uuid::Uuid::new_v4()));
        let had_existing = final_dir.exists();
        if had_existing {
            fs::rename(&final_dir, &backup)?;
        }
        if let Err(error) = fs::rename(&staging, &final_dir) {
            let _ = fs::remove_dir_all(&staging);
            if had_existing {
                let _ = fs::rename(&backup, &final_dir);
            }
            return Err(RsiError::Io(error));
        }
        if had_existing {
            let _ = fs::remove_dir_all(&backup);
        }

        // Verify exactly what landed on disk before claiming success.
        let verification = verify_skill_bundle_with_key(&final_dir, &self.public_key_hex)?;
        if !verification.valid || verification.skill_name != skill_name {
            return Err(RsiError::SkillVerification(
                "freshly distilled bundle failed post-write verification".to_string(),
            ));
        }

        Ok(SkillBundle {
            dir: final_dir,
            manifest,
            signature,
        })
    }

    /// Sign a manifest: Ed25519 over the BLAKE3 digest of canonical JSON.
    fn sign_manifest(&self, manifest: &SkillManifest) -> Result<SkillSignature, RsiError> {
        let preimage = manifest_preimage(manifest)?;
        let digest = blake3::hash(preimage.as_bytes());
        let signature = self.signing_key.sign(digest.as_bytes());
        Ok(SkillSignature {
            algorithm: SIGNATURE_ALGORITHM.to_string(),
            signature: hex::encode(signature.to_bytes()),
            digest_blake3: hex::encode(digest.as_bytes()),
            digest_sha256: sha256_hex(preimage.as_bytes()),
        })
    }
}

/// Canonical manifest preimage bytes (UTF-8 JSON text is returned as `String`).
fn manifest_preimage(manifest: &SkillManifest) -> Result<String, RsiError> {
    let value = serde_json::to_value(manifest)?;
    Ok(canonical_json(&value))
}

fn try_create_key(path: &Path) -> Result<Option<SigningKey>, RsiError> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let mut contents = hex::encode(signing_key.to_bytes());
    contents.push('\n');
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            drop(file);
            qat_ledger::restrict_new_key_path(path).map_err(RsiError::Skill)?;
            Ok(Some(signing_key))
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(None),
        Err(error) => Err(RsiError::Io(error)),
    }
}

fn parse_signing_key(text: &str) -> Result<SigningKey, RsiError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(RsiError::Crypto(
            "rsi-skills.ed25519 is empty; expected a 64-character hex Ed25519 seed".to_string(),
        ));
    }
    let bytes = hex::decode(trimmed).map_err(|_| {
        RsiError::Crypto(
            "rsi-skills.ed25519 is not hex; expected a 64-character hex Ed25519 seed".to_string(),
        )
    })?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| {
        RsiError::Crypto(
            "rsi-skills.ed25519 must contain a 32-byte Ed25519 seed (64 hex characters)"
                .to_string(),
        )
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

fn evidence_label(evidence: EvidenceClass) -> &'static str {
    match evidence {
        EvidenceClass::Observed => "observed",
        EvidenceClass::Inferred => "inferred",
    }
}

fn single_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn yaml_double_quoted(text: &str) -> String {
    let mut output = String::from("\"");
    for character in single_line(text).chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '"' => output.push_str("\\\""),
            '\n' => output.push_str("\\n"),
            other => output.push(other),
        }
    }
    output.push('"');
    output
}

/// Render the human-readable `SKILL.md` for a manifest.
fn render_skill_markdown(manifest: &SkillManifest) -> String {
    let episode = &manifest.episode;
    let observed_steps = episode
        .steps
        .iter()
        .filter(|step| step.evidence == EvidenceClass::Observed)
        .count();
    let inferred_steps = episode.steps.len() - observed_steps;
    let mut output = String::new();
    output.push_str("---\n");
    output.push_str(&format!("name: {}\n", manifest.skill_name));
    output.push_str(&format!(
        "description: {}\n",
        yaml_double_quoted(&manifest.description)
    ));
    output.push_str(&format!("version: {}\n", manifest.version));
    output.push_str(&format!("schema: {}\n", manifest.schema));
    output.push_str("---\n\n");
    output.push_str(&format!("# {}\n\n", single_line(&episode.title)));
    output.push_str(&format!("{}\n\n", episode.goal.trim()));
    output.push_str("## When to use\n\n");
    output.push_str(&format!(
        "Use the `{}` tool (version `{}`) when the task matches the episode goal: {}\n\n",
        manifest.skill_name,
        manifest.version,
        single_line(&episode.goal)
    ));
    output.push_str("## Procedure\n\n");
    for step in &episode.steps {
        output.push_str(&format!(
            "{}. **{}** — {} *(evidence: {})*\n",
            step.index,
            single_line(&step.action),
            single_line(&step.observation),
            evidence_label(step.evidence)
        ));
    }
    output.push('\n');
    output.push_str("## Outcome\n\n");
    output.push_str(&format!("- outcome: `{}`\n", episode.outcome.as_str()));
    output.push_str(&format!(
        "- outcome notes: {}\n",
        if episode.outcome_notes.trim().is_empty() {
            "(none)".to_string()
        } else {
            single_line(&episode.outcome_notes)
        }
    ));
    output.push_str(&format!("- episode id: `{}`\n", episode.id));
    output.push_str(&format!(
        "- recorded at (us): {}\n\n",
        manifest.created_at_us
    ));

    output.push_str("## Tool\n\n");
    output.push_str(&format!(
        "- component: `{}` — WIT world `qat:tool/tool`, export `run: func(input: string) -> string`\n",
        manifest.tool.wasm_file
    ));
    output.push_str(&format!("- wasm sha256: `{}`\n", manifest.tool.wasm_sha256));
    output.push_str(&format!("- wasm blake3: `{}`\n", manifest.tool.wasm_blake3));
    output.push_str(&format!("- wasm bytes: {}\n", manifest.tool.wasm_bytes));
    output.push_str(&format!(
        "- sandbox cases passed before mount: {}\n",
        manifest.tool.sandbox_cases
    ));
    output.push_str(
        "- invocation: mount `tool.wasm` in the QAT RSI hot registry and call `run` by the tool name; no WASI imports, no ambient capabilities.\n\n",
    );

    output.push_str("## Evidence & provenance\n\n");
    output.push_str(&format!(
        "- source evidence: `{}` (the episodic record)\n",
        evidence_label(manifest.source_evidence)
    ));
    output.push_str(&format!(
        "- procedure evidence: `{}` (a procedure distilled from episodes is an inference, not a raw observation)\n",
        evidence_label(manifest.procedure_evidence)
    ));
    output.push_str(&format!(
        "- steps: {observed_steps} observed, {inferred_steps} inferred\n"
    ));
    output.push_str(&format!(
        "- issuer public key (Ed25519): `{}`\n",
        manifest.issuer_public_key
    ));
    output.push_str(&format!(
        "- signature: Ed25519 over the BLAKE3 digest of the canonical `{}` manifest (which includes the SHA-256 of this file)\n",
        SKILL_JSON_FILE
    ));
    output.push_str(&format!("- generator: `{}`\n", manifest.generator));
    output.push('\n');
    output.push_str(
        "Verify with `qat_rsi::verify_skill_bundle(dir)`; any edit to this file, `tool.wasm`, `source.rs` or a manifest field invalidates the bundle.\n",
    );
    output
}

/// Read and verify `skill.json`, the signature, and every file digest in a
/// skill directory. The issuer key embedded in the manifest is used.
pub fn verify_skill_bundle(dir: impl AsRef<Path>) -> Result<SkillVerification, RsiError> {
    verify_skill_bundle_inner(dir.as_ref(), None)
}

/// Verify a skill directory and require the manifest issuer key to equal
/// `expected_public_key_hex` (pin the QAT RSI issuer key).
pub fn verify_skill_bundle_with_key(
    dir: impl AsRef<Path>,
    expected_public_key_hex: &str,
) -> Result<SkillVerification, RsiError> {
    verify_skill_bundle_inner(dir.as_ref(), Some(expected_public_key_hex))
}

fn verify_skill_bundle_inner(
    dir: &Path,
    expected_public_key_hex: Option<&str>,
) -> Result<SkillVerification, RsiError> {
    let fail = |message: String| RsiError::SkillVerification(message);
    let skill_json_path = dir.join(SKILL_JSON_FILE);
    let skill_json = fs::read_to_string(&skill_json_path).map_err(|error| {
        fail(format!(
            "cannot read {}: {error}",
            skill_json_path.display()
        ))
    })?;
    let document: SignedSkillDocument = serde_json::from_str(&skill_json).map_err(|error| {
        fail(format!(
            "skill.json is not a valid signed document: {error}"
        ))
    })?;
    let manifest = &document.manifest;
    let signature = &document.signature;

    if manifest.schema != SKILL_SCHEMA {
        return Err(fail(format!(
            "unexpected skill schema `{}` (expected `{SKILL_SCHEMA}`)",
            manifest.schema
        )));
    }
    validate_tool_name(&manifest.skill_name)
        .map_err(|error| fail(format!("manifest skill name is invalid: {error}")))?;
    validate_version(&manifest.version)
        .map_err(|error| fail(format!("manifest version is invalid: {error}")))?;
    manifest
        .episode
        .validate()
        .map_err(|error| fail(format!("manifest episode is invalid: {error}")))?;
    if manifest.episode.title.trim() != manifest.description {
        return Err(fail(
            "manifest description does not match the episode title".to_string(),
        ));
    }
    if manifest.procedure_evidence != EvidenceClass::Inferred {
        return Err(fail(
            "distilled procedure evidence must be classified as inferred".to_string(),
        ));
    }
    if manifest.source_evidence != manifest.episode.evidence {
        return Err(fail(
            "source evidence class does not match the episode evidence class".to_string(),
        ));
    }
    if signature.algorithm != SIGNATURE_ALGORITHM {
        return Err(fail(format!(
            "unsupported signature algorithm `{}`",
            signature.algorithm
        )));
    }
    if manifest.issuer_public_key != manifest.issuer_public_key.to_ascii_lowercase() {
        return Err(fail("issuer public key must be lowercase hex".to_string()));
    }
    if let Some(expected) = expected_public_key_hex {
        if manifest.issuer_public_key != expected.to_ascii_lowercase() {
            return Err(fail(format!(
                "issuer public key {} does not match pinned key {}",
                manifest.issuer_public_key, expected
            )));
        }
    }

    // 1. Recompute the canonical manifest digests and check the signature.
    let preimage = manifest_preimage(manifest)?;
    let expected_digest = blake3::hash(preimage.as_bytes());
    let expected_digest_hex = hex::encode(expected_digest.as_bytes());
    if signature.digest_blake3 != expected_digest_hex {
        return Err(fail(
            "signed manifest digest does not match the manifest content".to_string(),
        ));
    }
    if signature.digest_sha256 != sha256_hex(preimage.as_bytes()) {
        return Err(fail(
            "signed manifest SHA-256 digest does not match the manifest content".to_string(),
        ));
    }
    let public_key_bytes: [u8; 32] = hex::decode(&manifest.issuer_public_key)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| fail("issuer public key is not 32-byte hex".to_string()))?;
    let verifying_key = VerifyingKey::from_bytes(&public_key_bytes)
        .map_err(|error| fail(format!("issuer public key is invalid: {error}")))?;
    let signature_bytes =
        hex::decode(&signature.signature).map_err(|_| fail("signature is not hex".to_string()))?;
    let ed25519_signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| fail("signature is not a 64-byte Ed25519 signature".to_string()))?;
    verifying_key
        .verify_strict(expected_digest.as_bytes(), &ed25519_signature)
        .map_err(|error| fail(format!("Ed25519 signature does not verify: {error}")))?;

    // 2. The separate signature file must agree with the signed document.
    let sig_path = dir.join(SKILL_SIG_FILE);
    let sig_file = fs::read_to_string(&sig_path)
        .map_err(|error| fail(format!("cannot read {}: {error}", sig_path.display())))?;
    if sig_file.trim() != signature.signature {
        return Err(fail(format!(
            "{} does not match the signature in {}",
            SKILL_SIG_FILE, SKILL_JSON_FILE
        )));
    }

    // 3. Directory name must equal the signed skill name.
    let directory_name = dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| fail("skill directory has no valid name".to_string()))?;
    if directory_name != manifest.skill_name {
        return Err(fail(format!(
            "directory name `{directory_name}` does not match signed skill name `{}`",
            manifest.skill_name
        )));
    }

    // 4. Every artifact hash must match the signed manifest.
    let mut files_checked = 0usize;
    let wasm_path = dir.join(TOOL_WASM_FILE);
    let wasm = fs::read(&wasm_path)
        .map_err(|error| fail(format!("cannot read {}: {error}", wasm_path.display())))?;
    if wasm.len() != manifest.tool.wasm_bytes {
        return Err(fail(format!(
            "tool.wasm is {} bytes, manifest says {}",
            wasm.len(),
            manifest.tool.wasm_bytes
        )));
    }
    if sha256_hex(&wasm) != manifest.tool.wasm_sha256 {
        return Err(fail(
            "tool.wasm SHA-256 does not match the manifest".to_string(),
        ));
    }
    if blake3_hex(&wasm) != manifest.tool.wasm_blake3 {
        return Err(fail(
            "tool.wasm BLAKE3 does not match the manifest".to_string(),
        ));
    }
    if manifest.files.tool_wasm_sha256 != manifest.tool.wasm_sha256 {
        return Err(fail(
            "manifest tool hash fields disagree with each other".to_string(),
        ));
    }
    files_checked += 1;

    let md_path = dir.join(SKILL_MD_FILE);
    let markdown = fs::read(&md_path)
        .map_err(|error| fail(format!("cannot read {}: {error}", md_path.display())))?;
    if sha256_hex(&markdown) != manifest.files.skill_md_sha256 {
        return Err(fail(
            "SKILL.md SHA-256 does not match the signed manifest".to_string(),
        ));
    }
    files_checked += 1;

    let source_path = dir.join(SOURCE_FILE);
    match (&manifest.files.source_sha256, source_path.exists()) {
        (Some(expected), true) => {
            let source = fs::read(&source_path)
                .map_err(|error| fail(format!("cannot read {}: {error}", source_path.display())))?;
            if sha256_hex(&source) != *expected {
                return Err(fail(
                    "source.rs SHA-256 does not match the signed manifest".to_string(),
                ));
            }
            files_checked += 1;
        }
        (Some(_), false) => {
            return Err(fail(format!(
                "manifest lists {SOURCE_FILE} but the file is missing"
            )));
        }
        (None, true) => {
            return Err(fail(format!(
                "{SOURCE_FILE} is present but not covered by the signed manifest"
            )));
        }
        (None, false) => {}
    }

    // 5. Tool metadata must be internally consistent.
    if manifest.tool.name != manifest.skill_name || manifest.tool.version != manifest.version {
        return Err(fail(
            "tool metadata does not match the signed skill name/version".to_string(),
        ));
    }

    Ok(SkillVerification {
        skill_name: manifest.skill_name.clone(),
        valid: true,
        public_key_hex: manifest.issuer_public_key.clone(),
        tool_wasm_sha256: manifest.tool.wasm_sha256.clone(),
        tool_wasm_blake3: manifest.tool.wasm_blake3.clone(),
        skill_md_sha256: manifest.files.skill_md_sha256.clone(),
        digest_blake3: signature.digest_blake3.clone(),
        source_evidence: manifest.source_evidence,
        procedure_evidence: manifest.procedure_evidence,
        files_checked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations::TestCase;

    fn sample_episode() -> Episode {
        Episode::observed(
            "ep-0001",
            "Normalize JSON safely",
            "Turn arbitrary JSON into canonical text",
        )
        .with_step(EpisodeStep::observed(
            0,
            "Mount json-tool",
            "tool.json-tool v0.1.0 mounted after 4 sandbox cases",
        ))
        .with_step(EpisodeStep::inferred(
            1,
            "Generalize",
            "canonical ordering works for nested objects",
        ))
        .with_outcome(EpisodeOutcome::Success, "all cases matched")
        .with_tag("json")
        .at(1_700_000_000_000_000)
    }

    fn sample_artifact() -> SkillArtifact {
        SkillArtifact {
            tool_name: "json-tool".to_string(),
            version: "0.1.0".to_string(),
            wasm: b"\0asm\x0d\x00\x01\x00fake-component-payload".to_vec(),
            source: Some("#![no_std]\n// source".to_string()),
            test_cases: vec![TestCase::new("{}", "{}")],
        }
    }

    #[test]
    fn distill_writes_expected_bundle_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let distiller = SkillDistiller::generate();
        let bundle = distiller
            .distill(&sample_episode(), &sample_artifact(), Some(dir.path()))
            .unwrap();
        assert_eq!(bundle.dir, dir.path().join("json-tool"));
        assert!(bundle.dir.join(SKILL_MD_FILE).is_file());
        assert!(bundle.dir.join(TOOL_WASM_FILE).is_file());
        assert!(bundle.dir.join(SKILL_JSON_FILE).is_file());
        assert!(bundle.dir.join(SKILL_SIG_FILE).is_file());
        assert!(bundle.dir.join(SOURCE_FILE).is_file());

        let markdown = fs::read_to_string(bundle.dir.join(SKILL_MD_FILE)).unwrap();
        assert!(markdown.contains("## Procedure"));
        assert!(markdown.contains("evidence: observed"));
        assert!(markdown.contains("evidence: inferred"));
        assert!(markdown.contains("procedure evidence: `inferred`"));

        let verification = bundle.verify().unwrap();
        assert!(verification.valid);
        assert_eq!(verification.skill_name, "json-tool");
        assert_eq!(verification.source_evidence, EvidenceClass::Observed);
        assert_eq!(verification.procedure_evidence, EvidenceClass::Inferred);
        assert_eq!(verification.files_checked, 3);
        bundle.verify_with_key(distiller.public_key_hex()).unwrap();
        assert!(verify_skill_bundle_with_key(&bundle.dir, &"00".repeat(32)).is_err());
    }

    #[test]
    fn tampering_with_skill_md_wasm_manifest_or_source_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let distiller = SkillDistiller::generate();
        let bundle = distiller
            .distill(&sample_episode(), &sample_artifact(), Some(dir.path()))
            .unwrap();

        let md_path = bundle.dir.join(SKILL_MD_FILE);
        let original_md = fs::read(&md_path).unwrap();
        fs::write(&md_path, b"tampered procedure").unwrap();
        assert!(verify_skill_bundle(&bundle.dir).is_err());
        fs::write(&md_path, &original_md).unwrap();
        assert!(verify_skill_bundle(&bundle.dir).is_ok());

        let wasm_path = bundle.dir.join(TOOL_WASM_FILE);
        let original_wasm = fs::read(&wasm_path).unwrap();
        let mut tampered_wasm = original_wasm.clone();
        tampered_wasm[6] ^= 0xff;
        fs::write(&wasm_path, &tampered_wasm).unwrap();
        assert!(verify_skill_bundle(&bundle.dir).is_err());
        fs::write(&wasm_path, &original_wasm).unwrap();

        let source_path = bundle.dir.join(SOURCE_FILE);
        fs::write(&source_path, b"// tampered").unwrap();
        assert!(verify_skill_bundle(&bundle.dir).is_err());
        fs::write(&source_path, sample_artifact().source.unwrap()).unwrap();

        let json_path = bundle.dir.join(SKILL_JSON_FILE);
        let original_json = fs::read_to_string(&json_path).unwrap();
        let mut document: SignedSkillDocument = serde_json::from_str(&original_json).unwrap();
        document.manifest.description = "tampered description".to_string();
        document.manifest.episode.title = "tampered description".to_string();
        fs::write(&json_path, serde_json::to_string_pretty(&document).unwrap()).unwrap();
        assert!(verify_skill_bundle(&bundle.dir).is_err());
        fs::write(&json_path, &original_json).unwrap();

        let sig_path = bundle.dir.join(SKILL_SIG_FILE);
        fs::write(&sig_path, "00".repeat(64)).unwrap();
        assert!(verify_skill_bundle(&bundle.dir).is_err());
        fs::write(&sig_path, format!("{}\n", bundle.signature.signature)).unwrap();
        assert!(verify_skill_bundle(&bundle.dir).is_ok());
    }

    #[test]
    fn signing_key_is_persisted_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let first = SkillDistiller::open(dir.path()).unwrap();
        let second = SkillDistiller::open(dir.path()).unwrap();
        assert_eq!(first.public_key_hex(), second.public_key_hex());
        assert!(dir.path().join(SKILL_KEY_FILE).is_file());
        let hex_key = fs::read_to_string(dir.path().join(SKILL_KEY_FILE)).unwrap();
        assert_eq!(hex_key.trim().len(), 64);
    }

    #[cfg(unix)]
    #[test]
    fn world_readable_skill_key_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        SkillDistiller::open(dir.path()).unwrap();
        let key_path = dir.path().join(SKILL_KEY_FILE);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let error = match SkillDistiller::open(dir.path()) {
            Ok(_) => panic!("world-readable skill key must be refused"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("0600") || error.to_string().contains("group or other"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let distiller = SkillDistiller::generate();
        let mut episode = sample_episode();
        episode.steps.clear();
        assert!(distiller
            .distill(&episode, &sample_artifact(), Some(dir.path()))
            .is_err());

        let mut artifact = sample_artifact();
        artifact.wasm = b"not wasm".to_vec();
        assert!(distiller
            .distill(&sample_episode(), &artifact, Some(dir.path()))
            .is_err());

        let mut artifact = sample_artifact();
        artifact.tool_name = "../escape".to_string();
        assert!(distiller
            .distill(&sample_episode(), &artifact, Some(dir.path()))
            .is_err());
    }
}
