//! `ForgeEngine` — the forge façade wired into the shared QAT runtime.
//!
//! The engine composes the pure modules in this crate with three runtime
//! facilities:
//!
//! * **scope** — [`ForgeEngine::run_campaign`] first asks the default-deny
//!   capability engine for `fuzz` on the target. A grant may name the target's
//!   file name (`ScopeTarget::Process`, for example `fixture.py`) or the
//!   target's SHA-256 (`ScopeTarget::BinarySha256`). Nothing is executed when
//!   both checks are denied.
//! * **ledger** — taint findings, replayed crashes and patch proposals are
//!   appended as `Vulnerability` / `Patch` nodes with the narrowest honest
//!   evidence class: static taint conclusions and unverified crashes are
//!   `Inferred`; a crash replayed with the same fault and a patch proven by an
//!   executed before/after check are `Observed`. Recording is idempotent per
//!   `event_id`.
//! * **bus** — [`ForgeEngine::record_crash`] publishes one
//!   `qat.forge.crash.verified` frame per report that contains at least one
//!   replayed, same-fault-verified crash. The payload names the ledger node
//!   ids, hashes, signature and ledger head so downstream engines
//!   (`qat-strike`, `qat-ring0`, UI) can act without re-reading the ledger.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use qat_core_lib::ledger::{EvidenceClass, LedgerNode, NodeDraft, NodeKind};
use qat_core_lib::scope::ScopeTarget;
use qat_core_lib::QatRuntime;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::campaign::{CampaignReport, CampaignSpec, CrashRecord, FuzzCampaign};
use crate::error::ForgeError;
use crate::patch::{PatchProposal, PatchSynthesizer, PatchVerification, VerifyPlan};
use crate::taint::{TaintAuditor, TaintFinding, TaintReport};
use crate::triage::{CrashEvidence, CrashSignature, CrashTriage};
use crate::util::{now_us, rfc3339_utc, sha256_file, sha256_hex, truncate_chars};

/// Local bus topic published when a campaign crash has been replayed with the
/// same fault signature.
pub const CRASH_VERIFIED_TOPIC: &str = "qat.forge.crash.verified";
/// Schema identifier carried in the verified-crash bus payload.
pub const CRASH_VERIFIED_SCHEMA: &str = "qat.forge.crash.verified/v1";
/// Schema identifier carried in taint ledger nodes.
pub const TAINT_SCHEMA: &str = "qat.forge.taint/v1";
/// Schema identifier carried in crash ledger nodes.
pub const CRASH_SCHEMA: &str = "qat.forge.crash/v1";
/// Schema identifier carried in patch ledger nodes.
pub const PATCH_SCHEMA: &str = "qat.forge.patch/v1";

/// One verified crash referenced by a [`CrashVerifiedEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCrashRef {
    /// Ledger node id of the `Vulnerability` record.
    pub node_id: String,
    /// Signature hash (also the dedupe key).
    pub signature_hash: String,
    /// Classified crash category.
    pub category: crate::triage::CrashCategory,
    /// Normalised primary diagnostic line.
    pub summary: String,
    /// SHA-256 of the exact crashing input.
    pub input_sha256: String,
    /// Exit code of the first observation.
    pub exit_code: Option<i32>,
    /// Whether the first observation timed out.
    pub timed_out: bool,
    /// Evidence class stored on the ledger node (`observed` here).
    pub evidence_class: String,
}

/// Serialized on the `qat.forge.crash.verified` local bus topic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashVerifiedEvent {
    /// Fixed schema tag ([`CRASH_VERIFIED_SCHEMA`]).
    pub schema: String,
    /// Producing engine (`"qat-forge"`).
    pub engine: String,
    /// Observation time as Unix microseconds.
    pub observed_at_us: i64,
    /// Observation time as RFC 3339 UTC.
    pub observed_utc: String,
    /// Target path as supplied in the campaign specification.
    pub target: String,
    /// SHA-256 of the target file.
    pub target_sha256: String,
    /// Deterministic digest of the campaign report.
    pub campaign_digest: String,
    /// Ledger head after the crash nodes were appended.
    pub ledger_head: Option<String>,
    /// The verified crashes in the order they were recorded.
    pub crashes: Vec<VerifiedCrashRef>,
}

/// Summary of one [`ForgeEngine::record_crash`] call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordOutcome {
    /// Ids of the `Vulnerability` nodes appended by this call.
    pub node_ids: Vec<String>,
    /// Crashes already present in the ledger (same `event_id`) and therefore
    /// not appended again.
    pub skipped_existing: usize,
    /// How many recorded crashes were verified by replay.
    pub verified_crashes: usize,
    /// Local bus sequence assigned to the `qat.forge.crash.verified` frame,
    /// or `None` when no verified crash existed.
    pub event_sequence: Option<u64>,
    /// UTC timestamp of the recording call, in Unix microseconds.
    pub observed_at_us: i64,
}

/// Forge engine bound to a shared [`QatRuntime`].
#[derive(Clone)]
pub struct ForgeEngine {
    runtime: Arc<QatRuntime>,
}

impl ForgeEngine {
    /// Create a forge engine over the shared runtime (ledger, scope, bus,
    /// router).
    pub fn new(runtime: Arc<QatRuntime>) -> Self {
        ForgeEngine { runtime }
    }

    /// The shared runtime this engine is bound to.
    pub fn runtime(&self) -> &Arc<QatRuntime> {
        &self.runtime
    }

    /// Statically audit one C-like source file and record each taint finding
    /// as an `Inferred` `Vulnerability` node.
    ///
    /// Static audit only reads the file; it does not launch or instrument a
    /// target, so no active-operation capability is required. Recording is
    /// idempotent per `(source sha256, line, sink, variable, source)`.
    pub fn audit(&self, path: impl AsRef<Path>) -> Result<TaintReport, ForgeError> {
        let report = TaintAuditor::audit_path(path.as_ref())?;
        let known = self.existing_event_ids()?;
        let observed_at_us = now_us();
        let observed_utc = rfc3339_utc(observed_at_us);
        for finding in &report.findings {
            let event_id = taint_event_id(&report.sha256, finding);
            if known.contains(&event_id) {
                continue;
            }
            let mut attributes: BTreeMap<String, Value> = BTreeMap::new();
            attributes.insert("schema".to_string(), json!(TAINT_SCHEMA));
            attributes.insert("event_id".to_string(), json!(event_id));
            attributes.insert("engine".to_string(), json!("qat-forge"));
            attributes.insert("analyzer".to_string(), json!("qat-forge/taint"));
            attributes.insert("file".to_string(), json!(report.file));
            attributes.insert("source_sha256".to_string(), json!(report.sha256));
            attributes.insert("line".to_string(), json!(finding.line));
            attributes.insert("source".to_string(), json!(finding.source));
            attributes.insert("sink".to_string(), json!(finding.sink));
            attributes.insert("variable".to_string(), json!(finding.variable));
            attributes.insert("severity".to_string(), json!(finding.severity.as_str()));
            attributes.insert("evidence".to_string(), json!(finding.evidence));
            attributes.insert("coverage_scope".to_string(), json!(report.coverage.scope));
            attributes.insert(
                "coverage_complete".to_string(),
                json!(report.coverage.complete),
            );
            attributes.insert("evidence_class".to_string(), json!("inferred"));
            attributes.insert("observed_at_us".to_string(), json!(observed_at_us));
            attributes.insert("observed_utc".to_string(), json!(observed_utc));
            let draft = NodeDraft {
                kind: NodeKind::Vulnerability,
                label: format!(
                    "forge-taint:{}:{}@{}:{}",
                    finding.sink, finding.variable, report.file, finding.line
                ),
                attributes,
                evidence: EvidenceClass::Inferred,
                parents: Vec::new(),
                created_at_us: Some(observed_at_us),
            };
            self.runtime.ledger.append_node(draft)?;
        }
        Ok(report)
    }

    /// Classify crash evidence without touching the ledger or bus.
    ///
    /// Accepts anything convertible into [`CrashEvidence`], including a
    /// `&CrashEvidence`, an owned `CrashEvidence` or a stderr `&str`.
    pub fn triage(&self, evidence: impl Into<CrashEvidence>) -> CrashSignature {
        let evidence = evidence.into();
        CrashTriage::classify(&evidence)
    }

    /// Run a deterministic fuzz campaign after authorizing the active `fuzz`
    /// operation against the target's file name or SHA-256.
    ///
    /// This does not write the ledger; hand the returned report to
    /// [`ForgeEngine::record_crash`] to persist and announce verified crashes.
    pub fn run_campaign(
        &self,
        spec: impl Into<CampaignSpec>,
    ) -> Result<CampaignReport, ForgeError> {
        let spec = spec.into();
        self.authorize_fuzz(&spec)?;
        FuzzCampaign::run(&spec)
    }

    /// Synthesize a source patch proposal for a taint finding.
    pub fn synthesize_patch(
        &self,
        source: &str,
        finding: &TaintFinding,
    ) -> Result<PatchProposal, ForgeError> {
        PatchSynthesizer::synthesize(source, finding)
    }

    /// Execute a before/after patch verification plan; see
    /// [`PatchSynthesizer::verify_patch`] for the honesty rules.
    pub fn verify_patch(
        &self,
        proposal: &PatchProposal,
        plan: &VerifyPlan,
    ) -> Result<PatchVerification, ForgeError> {
        PatchSynthesizer::verify_patch(proposal, plan)
    }

    /// Record every distinct crash in `report` as a ledger `Vulnerability`
    /// node and publish `qat.forge.crash.verified` for the replayed crashes.
    ///
    /// Evidence discipline: a crash that was replayed with the same fault is
    /// recorded as `Observed`; a crash that did not reproduce is recorded as
    /// `Inferred` and is NOT included in the verified bus event. Recording is
    /// idempotent per `(target sha256, signature hash, input sha256)`.
    pub fn record_crash(&self, report: &CampaignReport) -> Result<RecordOutcome, ForgeError> {
        let observed_at_us = now_us();
        let observed_utc = rfc3339_utc(observed_at_us);
        let known = self.existing_event_ids()?;
        let mut seen = known;
        let mut node_ids: Vec<String> = Vec::new();
        let mut skipped_existing = 0usize;
        let mut verified_refs: Vec<VerifiedCrashRef> = Vec::new();

        for crash in &report.crashes {
            let event_id = crash_event_id(&report.target_sha256, crash);
            if seen.contains(&event_id) {
                skipped_existing += 1;
                continue;
            }
            let (evidence_class, evidence_name) = if crash.verified {
                (EvidenceClass::Observed, "observed")
            } else {
                (EvidenceClass::Inferred, "inferred")
            };
            let mut attributes: BTreeMap<String, Value> = BTreeMap::new();
            attributes.insert("schema".to_string(), json!(CRASH_SCHEMA));
            attributes.insert("event_id".to_string(), json!(event_id));
            attributes.insert("engine".to_string(), json!("qat-forge"));
            attributes.insert("analyzer".to_string(), json!("qat-forge/crash-triage"));
            attributes.insert("topic".to_string(), json!(CRASH_VERIFIED_TOPIC));
            attributes.insert(
                "target".to_string(),
                json!(report.spec.target.display().to_string()),
            );
            attributes.insert("target_sha256".to_string(), json!(report.target_sha256));
            attributes.insert("campaign_digest".to_string(), json!(report.digest));
            attributes.insert(
                "input_mode".to_string(),
                json!(report.spec.input_mode.as_str()),
            );
            attributes.insert("input_sha256".to_string(), json!(crash.input_sha256));
            attributes.insert("input_len".to_string(), json!(crash.input.len()));
            attributes.insert("input_hex".to_string(), json!(hex::encode(&crash.input)));
            attributes.insert("iteration".to_string(), json!(crash.iteration));
            attributes.insert("campaign_seed".to_string(), json!(report.spec.seed));
            attributes.insert("exit_code".to_string(), json!(crash.exit_code));
            attributes.insert("timed_out".to_string(), json!(crash.timed_out));
            attributes.insert("occurrences".to_string(), json!(crash.occurrences));
            attributes.insert("signature_hash".to_string(), json!(crash.signature.hash));
            attributes.insert(
                "category".to_string(),
                json!(crash.signature.category.as_str()),
            );
            attributes.insert("summary".to_string(), json!(crash.signature.summary));
            attributes.insert("frames".to_string(), json!(crash.signature.frames));
            attributes.insert("verified".to_string(), json!(crash.verified));
            attributes.insert(
                "replay_exit_code".to_string(),
                json!(crash.replay_exit_code),
            );
            attributes.insert(
                "replay_timed_out".to_string(),
                json!(crash.replay_timed_out),
            );
            attributes.insert(
                "replay_signature_hash".to_string(),
                json!(crash
                    .replay_signature
                    .as_ref()
                    .map(|signature| signature.hash.as_str())),
            );
            attributes.insert("stdout_sha256".to_string(), json!(crash.stdout_sha256));
            attributes.insert("stderr_sha256".to_string(), json!(crash.stderr_sha256));
            attributes.insert(
                "stderr_excerpt".to_string(),
                json!(truncate_chars(&crash.stderr, 2048)),
            );
            attributes.insert("evidence_class".to_string(), json!(evidence_name));
            attributes.insert("observed_at_us".to_string(), json!(observed_at_us));
            attributes.insert("observed_utc".to_string(), json!(observed_utc));
            let draft = NodeDraft {
                kind: NodeKind::Vulnerability,
                label: format!(
                    "forge-crash:{}:{}",
                    crash.signature.category.as_str(),
                    &crash.signature.hash[..12]
                ),
                attributes,
                evidence: evidence_class,
                parents: Vec::new(),
                created_at_us: Some(observed_at_us),
            };
            let node = self.runtime.ledger.append_node(draft)?;
            seen.insert(event_id);
            if crash.verified {
                verified_refs.push(VerifiedCrashRef {
                    node_id: node.id.clone(),
                    signature_hash: crash.signature.hash.clone(),
                    category: crash.signature.category,
                    summary: crash.signature.summary.clone(),
                    input_sha256: crash.input_sha256.clone(),
                    exit_code: crash.exit_code,
                    timed_out: crash.timed_out,
                    evidence_class: evidence_name.to_string(),
                });
            }
            node_ids.push(node.id);
        }

        let verified_crashes = verified_refs.len();
        let event_sequence = if verified_refs.is_empty() {
            None
        } else {
            let ledger_head = self.runtime.ledger.head()?;
            let event = CrashVerifiedEvent {
                schema: CRASH_VERIFIED_SCHEMA.to_string(),
                engine: "qat-forge".to_string(),
                observed_at_us,
                observed_utc,
                target: report.spec.target.display().to_string(),
                target_sha256: report.target_sha256.clone(),
                campaign_digest: report.digest.clone(),
                ledger_head,
                crashes: verified_refs,
            };
            Some(self.runtime.record_event(CRASH_VERIFIED_TOPIC, &event)?)
        };

        Ok(RecordOutcome {
            node_ids,
            skipped_existing,
            verified_crashes,
            event_sequence,
            observed_at_us,
        })
    }

    /// Record a patch proposal as a `Patch` node. A proposal whose
    /// verification ran and returned `Verified` is stored as `Observed`;
    /// everything else (no verification, or `Failed`/`Inconclusive`) is
    /// `Inferred`. Recording is idempotent per `(original sha, patched sha)`.
    pub fn record_patch(
        &self,
        proposal: &PatchProposal,
        verification: Option<&PatchVerification>,
    ) -> Result<LedgerNode, ForgeError> {
        let recorded_at_us = now_us();
        let patched_sha256 = sha256_hex(proposal.patched.as_bytes());
        let event_id = sha256_hex(
            format!(
                "qat-forge-patch-v1|{}|{}",
                proposal.original_sha256, patched_sha256
            )
            .as_bytes(),
        );
        let snapshot = self.runtime.ledger.checkout("")?;
        if let Some(existing) = snapshot.nodes.values().find(|node| {
            node.kind == NodeKind::Patch
                && node.attributes.get("event_id").and_then(Value::as_str)
                    == Some(event_id.as_str())
        }) {
            return Ok(existing.clone());
        }
        let verified = verification
            .map(|value| value.is_verified())
            .unwrap_or(false);
        let verification_status = verification
            .map(|value| value.status.as_str().to_string())
            .unwrap_or_else(|| "not_run".to_string());
        let (evidence_class, evidence_name) = if verified {
            (EvidenceClass::Observed, "observed")
        } else {
            (EvidenceClass::Inferred, "inferred")
        };
        let mut attributes: BTreeMap<String, Value> = BTreeMap::new();
        attributes.insert("schema".to_string(), json!(PATCH_SCHEMA));
        attributes.insert("event_id".to_string(), json!(event_id));
        attributes.insert("engine".to_string(), json!("qat-forge"));
        attributes.insert("file".to_string(), json!(proposal.file));
        attributes.insert(
            "original_sha256".to_string(),
            json!(proposal.original_sha256),
        );
        attributes.insert("patched_sha256".to_string(), json!(patched_sha256));
        attributes.insert(
            "unified_diff".to_string(),
            json!(proposal.unified_diff_text()),
        );
        attributes.insert("rationale".to_string(), json!(proposal.rationale));
        attributes.insert("confidence".to_string(), json!(proposal.confidence as f64));
        attributes.insert("preconditions".to_string(), json!(proposal.preconditions));
        attributes.insert(
            "verification_status".to_string(),
            json!(verification_status),
        );
        attributes.insert("verified".to_string(), json!(verified));
        attributes.insert(
            "verification_detail".to_string(),
            json!(verification.map(|value| value.detail.clone())),
        );
        attributes.insert("evidence_class".to_string(), json!(evidence_name));
        attributes.insert("observed_at_us".to_string(), json!(recorded_at_us));
        attributes.insert(
            "observed_utc".to_string(),
            json!(rfc3339_utc(recorded_at_us)),
        );
        let draft = NodeDraft {
            kind: NodeKind::Patch,
            label: format!("forge-patch:{}:{}", proposal.file, &patched_sha256[..12]),
            attributes,
            evidence: evidence_class,
            parents: Vec::new(),
            created_at_us: Some(recorded_at_us),
        };
        Ok(self.runtime.ledger.append_node(draft)?)
    }

    /// Authorize `fuzz` for the campaign target: either the target file name
    /// as a process scope or the target's SHA-256 as a binary scope.
    fn authorize_fuzz(&self, spec: &CampaignSpec) -> Result<(), ForgeError> {
        let metadata = std::fs::metadata(&spec.target).map_err(|error| {
            ForgeError::InvalidCampaign(format!(
                "target {} is not readable: {error}",
                spec.target.display()
            ))
        })?;
        if !metadata.is_file() {
            return Err(ForgeError::InvalidCampaign(format!(
                "target {} is not a regular file",
                spec.target.display()
            )));
        }
        let name = spec
            .target
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                ForgeError::InvalidCampaign(format!(
                    "target {} has no usable file name",
                    spec.target.display()
                ))
            })?;
        match self
            .runtime
            .authorize("fuzz", ScopeTarget::Process(name.to_string()))
        {
            Ok(_) => Ok(()),
            Err(process_denied) => {
                let digest = sha256_file(&spec.target)?;
                if self
                    .runtime
                    .authorize("fuzz", ScopeTarget::BinarySha256(digest))
                    .is_ok()
                {
                    Ok(())
                } else {
                    Err(ForgeError::Scope(process_denied))
                }
            }
        }
    }

    fn existing_event_ids(&self) -> Result<BTreeSet<String>, ForgeError> {
        let snapshot = self.runtime.ledger.checkout("")?;
        Ok(snapshot
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Vulnerability)
            .filter_map(|node| {
                node.attributes
                    .get("event_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .collect())
    }
}

fn taint_event_id(source_sha256: &str, finding: &TaintFinding) -> String {
    sha256_hex(
        format!(
            "qat-forge-taint-v1|{source_sha256}|{}|{}|{}|{}",
            finding.line, finding.sink, finding.variable, finding.source
        )
        .as_bytes(),
    )
}

fn crash_event_id(target_sha256: &str, crash: &CrashRecord) -> String {
    sha256_hex(
        format!(
            "qat-forge-crash-v1|{target_sha256}|{}|{}",
            crash.signature.hash, crash.input_sha256
        )
        .as_bytes(),
    )
}
