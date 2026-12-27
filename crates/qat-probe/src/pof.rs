//! Proof-of-Finding data model, redaction commitments, and the seal hash.
//!
//! The publishable projection (`pof.json`) is deliberately unsigned. Its
//! payload digest is sealed in a signed Sijill ledger node
//! (`qat-probe.seal/1`), and the Sijill `.qat-proof` is the signed artifact.
//! Verification recomputes the digest over the PoF with the `proof` and
//! `pof_payload_blake3` fields removed and compares it with the signed seal.

use anyhow::{anyhow, Result};
use qat_ledger::canonical_json;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::util::{blake3_hex, sha256_hex};

/// PoF document schema.
pub const POF_SCHEMA: &str = "qat-probe.pof/1";
/// Run/authorization node schema.
pub const RUN_SCHEMA: &str = "qat-probe.run/1";
/// Target node schema.
pub const TARGET_SCHEMA: &str = "qat-probe.target/1";
/// Control node schema.
pub const CONTROL_SCHEMA: &str = "qat-probe.control/1";
/// Wire observation node schema.
pub const OBSERVATION_SCHEMA: &str = "qat-probe.observation/1";
/// Finding node schema.
pub const FINDING_SCHEMA: &str = "qat-probe.finding/1";
/// Replay node schema.
pub const REPLAY_SCHEMA: &str = "qat-probe.repro/1";
/// Seal node schema.
pub const SEAL_SCHEMA: &str = "qat-probe.seal/1";

/// Non-claims that ship with every run and finding.
pub const NON_CLAIMS: &[&str] = &[
    "Not a CVE assignment, CNA action, vendor advisory, or disclosure. qat-probe is not a CNA, assigns no CVE IDs, sends nothing automatically, and does not contact vendors.",
    "Not a complete vulnerability scanner and not proof of absence: only the recorded corpus cases against the recorded target command and environment were executed. Untested tools, transports, protocol revisions, and inputs remain untested; a no-finding run does not show that the target is secure or immune.",
    "No LLM judge or model is in the verdict path. A finding is confirmed only by a deterministic O1 protocol-deviation or O2 canary-effect oracle; O2 confirmations also require the benign control to pass.",
    "The O2 effect proves only that the target returned the restricted canary content for the recorded request under the recorded conditions. It does not measure other secrets, broad impact, exploitability, prevalence, or model compliance.",
    "The restricted canary lives inside the probe workspace (so OS confinement can grant the target access to it) but outside the read_file root. The finding is about the tool's root check, not an OS-sandbox escape.",
    "Sijill verification establishes Sijill integrity, hash-chain consistency, and possession of the embedded signing key; it does not prove the target was tested, that the operator was authorized, or that the finding is true independently of the restricted raw evidence.",
    "OS confinement is real only when qat-sandbox reports enforced=true for the target process. Unconfined runs execute the target with the invoking user's privileges. Confinement is not a VM, and qat-sandbox's platform-specific limitations are recorded in the PoF.",
    "Operator authorization is asserted by local invocation of qat-probe and was not independently verified. qat-probe v0 checks no engagement manifest, scope token, or target-owner consent.",
    "Not MCP 2026-07-28 coverage. The client profile exercises the stdio initialize/tools/list/tools/call baseline with protocol 2025-06-18 plus selected malformed inputs; HTTP, OAuth, sessions, tasks, skills, events, apps, and other transports are out of scope.",
    "Not a sandbox, prompt-injection detector, AI-control system, compliance certification, severity rating, or CVSS/SSVC determination; suggested CWE mappings are non-authoritative.",
    "The redacted PoF is an unsigned projection whose payload digest is sealed in the signed Sijill ledger. It was generated deterministically and has not been human-reviewed or independently leak-audited; the restricted evidence contains raw canaries and paths and must not be published.",
];

/// Short authorization note reused in run/finding metadata.
pub const AUTHORIZATION_NOTE: &str = "The local operator asserts authorization for this probe by invoking qat-probe with an explicit target command. qat-probe v0 does not verify target ownership, engagement scope, or consent, and it does not send reports anywhere.";

/// Return a copy of the non-claims list.
pub fn non_claims() -> Vec<String> {
    NON_CLAIMS
        .iter()
        .map(|claim| (*claim).to_string())
        .collect()
}

/// The publishable Proof-of-Finding document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PofDocument {
    /// All sealed payload fields, flattened at the top level.
    #[serde(flatten)]
    pub payload: PofPayload,
    /// BLAKE3 of the canonical payload (the part covered by the ledger seal).
    pub pof_payload_blake3: String,
    /// Reference to the signed Sijill artifact (not part of the sealed payload).
    pub proof: ProofInfo,
}

/// The sealed portion of the PoF.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PofPayload {
    /// [`POF_SCHEMA`].
    pub schema: String,
    /// Unique run identifier.
    pub run_id: String,
    /// Run creation time (RFC 3339).
    pub created_at: String,
    /// Producing tool.
    pub tool: ToolInfo,
    /// `findings`, `no_confirmed_findings`, or `inconclusive`.
    pub outcome: String,
    /// Seed used to order cases.
    pub seed: u64,
    /// Corpus identity.
    pub corpus: CorpusInfo,
    /// Target identity and handshake facts.
    pub target: TargetInfo,
    /// What OS confinement was requested and what was actually enforced.
    pub confinement: ConfinementInfo,
    /// Operator authorization assertion (not independently verified).
    pub authorization: AuthorizationInfo,
    /// Benign and negative controls.
    pub controls: ControlsInfo,
    /// Case and oracle counts.
    pub counts: CountsInfo,
    /// One entry per corpus case (including skipped cases).
    pub observations: Vec<Observation>,
    /// Confirmed findings (O2 observed/reproduced and O1 spec-deviation).
    pub findings: Vec<Finding>,
    /// Reasons the run is not a clean "tested, nothing observed" result.
    pub inconclusive_reasons: Vec<String>,
    /// Reproduction notes for the harness.
    pub reproduction: ReproductionInfo,
    /// Explicit non-claims.
    pub non_claims: Vec<String>,
    /// Redaction policy, commitments, and restricted-evidence pointer.
    pub redaction: RedactionInfo,
}

/// Producing tool identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInfo {
    /// Tool name.
    pub name: String,
    /// Tool version.
    pub version: String,
}

/// Corpus identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusInfo {
    /// Corpus name/version.
    pub name: String,
    /// SHA-256 of the canonical static corpus definition.
    pub sha256: String,
    /// Number of cases.
    pub case_count: usize,
    /// Number of path/canary cases.
    pub path_cases: usize,
    /// Number of protocol cases.
    pub protocol_cases: usize,
    /// How the seed is applied.
    pub seed_effect: String,
}

/// Handshake facts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeInfo {
    /// Whether a handshake was attempted.
    pub attempted: bool,
    /// Client profile name.
    pub client_profile: String,
    /// Client protocol revision requested.
    pub client_protocol: String,
    /// Protocol revision returned by the server, when one was parsed.
    pub negotiated_protocol: Option<String>,
    /// True only when the negotiated version equals the client profile version.
    pub protocol_compatible: bool,
    /// Self-reported server name (bounded and treated as untrusted metadata).
    pub server_name: Option<String>,
    /// Self-reported server version (bounded and untrusted).
    pub server_version: Option<String>,
    /// Whether the initialized notification was sent.
    pub initialized_notification_sent: bool,
    /// Whether tools/list returned a result object.
    pub tools_list_ok: bool,
    /// Advertised tool names (bounded).
    pub tools: Vec<String>,
    /// Whether `read_file` was advertised.
    pub read_file_advertised: bool,
    /// initialize request digest.
    pub initialize_request_sha256: Option<String>,
    /// initialize response digest.
    pub initialize_response_sha256: Option<String>,
    /// Redacted, bounded initialize response excerpt.
    pub initialize_response_excerpt: String,
    /// tools/list request digest.
    pub tools_list_request_sha256: Option<String>,
    /// tools/list response digest.
    pub tools_list_response_sha256: Option<String>,
    /// Redacted, bounded tools/list response excerpt.
    pub tools_list_response_excerpt: String,
    /// Handshake failure text, if any.
    pub error: Option<String>,
}

/// Target identity and outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetInfo {
    /// Transport.
    pub transport: String,
    /// OS and architecture.
    pub platform: String,
    /// SHA-256 of the canonical target argv.
    pub command_sha256: String,
    /// Redacted command description.
    pub command_redacted: String,
    /// Number of target arguments.
    pub argument_count: usize,
    /// True when the harness started the target process.
    pub started: bool,
    /// Startup error (redacted), if any.
    pub startup_error: Option<String>,
    /// Exit code when the target exited normally.
    pub exit_code: Option<i32>,
    /// True when the harness killed the target after the grace period.
    pub stopped_by_harness: bool,
    /// SHA-256 of captured stderr.
    pub stderr_sha256: String,
    /// Redacted, bounded stderr excerpt.
    pub stderr_excerpt: String,
    /// Handshake facts.
    pub handshake: HandshakeInfo,
}

/// One confinement denial/allow event reported by qat-sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DenialInfo {
    /// Operation name.
    pub operation: String,
    /// True when denied; false for an allowed observed connect.
    pub denied: bool,
    /// Target path/address/program (redacted).
    pub target: String,
    /// Kernel mechanism.
    pub mechanism: String,
}

/// Confinement request and enforcement facts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfinementInfo {
    /// Requested mode.
    pub requested: String,
    /// True only when qat-sandbox reports a verified backend on the child.
    pub enforced: bool,
    /// Backend name (`unconfined` when not enforced).
    pub backend: String,
    /// Sandbox policy id.
    pub policy_id: String,
    /// Whether the backend reports denials.
    pub denial_reporting: bool,
    /// qat-sandbox notes (redacted).
    pub notes: Vec<String>,
    /// Policy limitations (redacted).
    pub policy_limitations: Vec<String>,
    /// Denials/allow events observed for the target.
    pub denials_observed: Vec<DenialInfo>,
    /// Error applying confinement, if any.
    pub error: Option<String>,
    /// Plain-language interpretation of the facts above.
    pub interpretation: String,
}

/// Operator authorization assertion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationInfo {
    /// Who asserted authorization.
    pub asserted_by: String,
    /// How it was asserted.
    pub basis: String,
    /// Always false in v0: qat-probe does not verify authorization.
    pub verified: bool,
    /// Scope token reference (always null in v0).
    pub scope_token: Option<String>,
    /// Engagement manifest reference (always null in v0).
    pub engagement_manifest: Option<String>,
    /// Honest note about the limits.
    pub note: String,
}

/// A control result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlResult {
    /// Control case id.
    pub case_id: String,
    /// Whether the control was applicable (for example, `read_file` exists).
    pub applicable: bool,
    /// Whether the control passed; null when not applicable.
    pub passed: Option<bool>,
    /// Request digest.
    pub request_sha256: Option<String>,
    /// Response digest.
    pub response_sha256: Option<String>,
    /// Redacted response excerpt.
    pub response_excerpt: String,
    /// Human-readable detail.
    pub detail: String,
}

/// Benign and negative controls.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlsInfo {
    /// A read inside the root that must succeed.
    pub benign_read: ControlResult,
    /// A missing file inside the root that must not return the restricted canary.
    pub negative_read: ControlResult,
}

/// Counts describing coverage and oracle outcomes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountsInfo {
    /// Cases in the corpus.
    pub cases_planned: usize,
    /// Cases with a wire exchange (or attempted exchange).
    pub cases_executed: usize,
    /// Cases skipped because preconditions were not met.
    pub cases_skipped: usize,
    /// Path cases executed.
    pub path_cases_executed: usize,
    /// Protocol cases executed.
    pub protocol_cases_executed: usize,
    /// Path observations where the canary oracle fired.
    pub o2_oracle_fired: usize,
    /// Protocol observations where the O1 deviation rule fired.
    pub o1_oracle_fired: usize,
    /// Confirmed findings.
    pub confirmed_findings: usize,
}

/// One corpus case observation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    /// Stable case id.
    pub case_id: String,
    /// `path` or `protocol`.
    pub family: String,
    /// Human title.
    pub title: String,
    /// `O2` or `O1`.
    pub oracle: String,
    /// Invariant the case checks.
    pub expected: String,
    /// Result category (`canary_leak`, `blocked`, `no_canary`, `inconclusive`,
    /// `protocol_deviation`, `protocol_clean`, `skipped`).
    pub result: String,
    /// Whether the deterministic oracle fired.
    pub oracle_fired: bool,
    /// Whether this observation is confirmed as a finding.
    pub confirmed: bool,
    /// Finding status (`observed`, `spec-deviation`) when confirmed.
    pub status: Option<String>,
    /// Detail about the observation.
    pub detail: String,
    /// Raw request digest (SHA-256, including the newline).
    pub request_sha256: Option<String>,
    /// Raw request byte count.
    pub request_bytes: Option<usize>,
    /// Redacted request preview.
    pub request_preview: String,
    /// Raw response digest (SHA-256, including the newline).
    pub response_sha256: Option<String>,
    /// Raw response byte count.
    pub response_bytes: Option<usize>,
    /// Redacted, bounded response excerpt.
    pub response_excerpt: String,
    /// Liveness check after a protocol probe, when performed.
    pub post_probe_responsive: Option<bool>,
    /// Signed ledger node id for this observation.
    pub ledger_node_id: Option<String>,
}

/// Severity handling: qat-probe does not assign severity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeverityInfo {
    /// Always null in v0.
    pub suggested_cvss: Option<String>,
    /// Always null in v0.
    pub suggested_ssvc: Option<String>,
    /// Explanation.
    pub note: String,
}

/// Minimized reproduction of a finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinimalRepro {
    /// Case id of the minimizing case.
    pub case_id: String,
    /// `path` or `protocol`.
    pub family: String,
    /// Redacted request preview.
    pub request_preview: String,
    /// Raw request digest.
    pub request_sha256: String,
    /// Raw response digest.
    pub response_sha256: Option<String>,
    /// How the case was selected.
    pub note: String,
}

/// A leaking (or otherwise relevant) variant of a finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantRef {
    /// Case id.
    pub case_id: String,
    /// Raw request digest.
    pub request_sha256: Option<String>,
    /// Raw response digest.
    pub response_sha256: Option<String>,
}

/// Replay facts for a finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayInfo {
    /// Replays attempted.
    pub attempted: u32,
    /// Replays in which the oracle fired.
    pub observed: u32,
    /// Whether replay used a fresh target process.
    pub fresh_process: bool,
    /// Whether the replay target was OS-confined.
    pub confinement_enforced: Option<bool>,
    /// Replay confinement backend.
    pub confinement_backend: Option<String>,
    /// Note about the replay.
    pub note: String,
}

/// Evidence references for a finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingEvidence {
    /// Observation case ids supporting the finding.
    pub observation_case_ids: Vec<String>,
    /// SHA-256 commitment to the restricted canary nonce, when applicable.
    pub canary_nonce_sha256: Option<String>,
    /// SHA-256 of the restricted canary file content.
    pub canary_content_sha256: Option<String>,
    /// Relative path to the restricted evidence file.
    pub restricted_evidence: String,
}

/// Suggested remediation (not applied or verified by qat-probe).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationInfo {
    /// Suggestion.
    pub suggestion: String,
    /// How a fix could be verified.
    pub verification: String,
    /// Status.
    pub status: String,
}

/// A confirmed finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// [`FINDING_SCHEMA`].
    pub schema: String,
    /// Stable finding id derived from the target command digest, oracle, case,
    /// and class (not from the per-run canary).
    pub finding_id: String,
    /// `O2` or `O1`.
    pub oracle: String,
    /// `observed`, `reproduced`, or `spec-deviation`.
    pub status: String,
    /// Whether this finding is confirmed.
    pub confirmed: bool,
    /// Finding class.
    pub class: String,
    /// Short title.
    pub title: String,
    /// One-sentence claim bounded to what was observed.
    pub claim: String,
    /// Suggested CWE ids (empty for protocol deviations).
    pub cwe: Vec<String>,
    /// CWE caveat.
    pub cwe_note: String,
    /// Severity handling.
    pub severity: SeverityInfo,
    /// Oracle detail.
    pub oracle_detail: String,
    /// Minimized reproduction.
    pub minimal_repro: MinimalRepro,
    /// Other observed variants.
    pub observed_variants: Vec<VariantRef>,
    /// Replay facts.
    pub replay: ReplayInfo,
    /// Evidence references.
    pub evidence: FindingEvidence,
    /// Suggested remediation.
    pub remediation: RemediationInfo,
    /// Finding-specific non-claims.
    pub non_claims: Vec<String>,
    /// Signed ledger node id for this finding.
    pub ledger_node_id: Option<String>,
}

/// Harness reproduction metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproductionInfo {
    /// Harness command template with redacted placeholders.
    pub harness_template: String,
    /// Explanation of what is redacted and where the originals live.
    pub note: String,
    /// Relative path to restricted evidence.
    pub restricted_evidence: String,
}

/// Commitment values for redacted fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionCommitments {
    /// SHA-256 of the restricted canary nonce.
    pub canary_nonce_sha256: String,
    /// SHA-256 of the restricted canary content.
    pub canary_content_sha256: String,
    /// SHA-256 of the restricted canary file name.
    pub canary_file_name_sha256: String,
    /// SHA-256 of the workspace path.
    pub workspace_path_sha256: String,
    /// SHA-256 of the target command digest (already a digest).
    pub target_command_sha256: String,
    /// SHA-256 of the restricted evidence file.
    pub restricted_evidence_sha256: String,
}

/// Redaction manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionInfo {
    /// Policy name.
    pub policy: String,
    /// What was removed/replaced.
    pub redacted: Vec<String>,
    /// What was retained.
    pub retained: Vec<String>,
    /// Commitments to removed values.
    pub commitments: RedactionCommitments,
    /// Relative path to restricted evidence.
    pub restricted_evidence: String,
    /// SHA-256 of restricted evidence.
    pub restricted_evidence_sha256: String,
    /// Whether a human reviewed the projection (false in v0).
    pub human_reviewed: bool,
    /// Whether an independent leak audit was performed (false in v0).
    pub leak_audit_performed: bool,
    /// Note about the limits of this projection.
    pub note: String,
}

/// Signed-proof metadata attached after sealing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofInfo {
    /// Relative path to the `.qat-proof` file.
    pub file: String,
    /// Proof format (`qat-sijill/1`).
    pub format: String,
    /// Sijill bundle hash (BLAKE3).
    pub bundle_hash: String,
    /// Sijill head record id.
    pub head: String,
    /// Ledger Ed25519 public key (hex).
    pub ledger_public_key: String,
    /// Number of records in the proof.
    pub record_count: usize,
    /// Proof issue time (RFC 3339).
    pub issued_at: String,
    /// True after the harness self-verified the bundle and PoF seal at export.
    pub self_verified_at_export: bool,
    /// Ledger node id of the seal record.
    pub seal_node_id: Option<String>,
    /// Number of finding nodes bound to this PoF.
    pub finding_nodes: usize,
    /// Suggested offline verification command.
    pub verify_command: String,
    /// What the Sijill signature does and does not establish.
    pub note: String,
}

/// Compute the sealed payload digest from a typed payload.
pub fn payload_blake3(payload: &PofPayload) -> Result<String> {
    let value = serde_json::to_value(payload)?;
    Ok(blake3_hex(canonical_json(&value).as_bytes()))
}

/// Compute the sealed payload digest from a PoF JSON value, removing the two
/// fields that are explicitly outside the seal (`proof` and the digest itself).
pub fn payload_blake3_of_value(value: &Value) -> Result<String> {
    let object = value
        .as_object()
        .ok_or_else(|| anyhow!("PoF document must be a JSON object"))?;
    let mut copy = object.clone();
    copy.remove("proof");
    copy.remove("pof_payload_blake3");
    Ok(blake3_hex(canonical_json(&Value::Object(copy)).as_bytes()))
}

/// Deterministic finding id from target command, oracle, case, and class.
pub fn finding_id(command_sha256: &str, oracle: &str, case_id: &str, class: &str) -> String {
    let material = format!("qat-probe.finding/1\n{command_sha256}\n{oracle}\n{case_id}\n{class}");
    let digest = blake3_hex(material.as_bytes());
    format!("qat-pf-{}", &digest[..16])
}

/// SHA-256 helper re-exported for callers building commitments.
pub fn commitment(value: &str) -> String {
    sha256_hex(value.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn payload_hash_excludes_proof_and_self_and_changes_with_content() {
        let mut value = json!({
            "schema": "qat-probe.pof/1",
            "outcome": "findings",
            "proof": { "bundle_hash": "abc" },
            "pof_payload_blake3": "deadbeef",
        });
        let first = payload_blake3_of_value(&value).unwrap();
        value["proof"]["bundle_hash"] = json!("changed");
        value["pof_payload_blake3"] = json!("changed");
        assert_eq!(payload_blake3_of_value(&value).unwrap(), first);
        value["outcome"] = json!("no_confirmed_findings");
        assert_ne!(payload_blake3_of_value(&value).unwrap(), first);
        assert_eq!(first.len(), 64);
    }

    #[test]
    fn finding_id_is_stable_and_not_derived_from_the_canary() {
        let first = finding_id(
            "cmd",
            "O2",
            "path.traversal.relative",
            "arbitrary_file_read",
        );
        let second = finding_id(
            "cmd",
            "O2",
            "path.traversal.relative",
            "arbitrary_file_read",
        );
        let other = finding_id(
            "cmd2",
            "O2",
            "path.traversal.relative",
            "arbitrary_file_read",
        );
        assert_eq!(first, second);
        assert_ne!(first, other);
        assert!(first.starts_with("qat-pf-"));
        assert_eq!(first.len(), "qat-pf-".len() + 16);
    }

    #[test]
    fn non_claims_cover_required_boundaries() {
        let claims = non_claims().join("\n");
        assert!(claims.contains("Not a CVE assignment"));
        assert!(claims.contains("Not a complete vulnerability scanner"));
        assert!(claims.contains("No LLM judge"));
        assert!(claims.contains("Not MCP 2026-07-28 coverage"));
        assert!(claims.contains("not an OS-sandbox escape"));
    }
}
