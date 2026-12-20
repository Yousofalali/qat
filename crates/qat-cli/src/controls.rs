//! `qat controls` — map one verified `.qat-proof` onto quoted framework provisions.
//!
//! The mapping lives in `standards/controls/mapping.json` and is embedded at
//! compile time so the command runs without the repository. `--mapping` loads a
//! replacement file. The command verifies the proof first and writes nothing if
//! verification fails. A row is `supports_in_part` or `does_not_address`. The
//! shipped mapping never uses `satisfies`: a tool-call proof cannot discharge
//! the organisational, retention, or legal duties quoted here.
//!
//! Verification without `--public-key` is internal consistency under the key
//! embedded in the proof. It is not proof of the operator's identity.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use qat_core_lib::ledger::{NodeKind, SijillBundle};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Embedded mapping. Update the data file to change quotations or rules.
pub const EMBEDDED_MAPPING: &str = include_str!("../../../standards/controls/mapping.json");

const REPORT_SCHEMA: &str = "qat-control-mapping-report/1";

/// Arguments for `qat controls`.
#[derive(Debug, Args, Clone)]
pub struct ControlsArgs {
    /// Signed `.qat-proof` to map. The proof must verify before any row is written.
    #[arg(long, value_name = "FILE")]
    pub proof: PathBuf,
    /// Pin the ledger Ed25519 public key (64 hex characters). Without this flag,
    /// verification accepts the key embedded in the proof.
    #[arg(long, value_name = "HEX")]
    pub public_key: Option<String>,
    /// Replacement mapping file. Defaults to the mapping embedded in this binary.
    #[arg(long, value_name = "FILE")]
    pub mapping: Option<PathBuf>,
    /// Write the machine-readable report to this path. Stdout still prints the report when `--json` is set.
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
    /// Write a self-contained HTML report to this path.
    #[arg(long, value_name = "FILE")]
    pub html: Option<PathBuf>,
    /// Print the machine-readable JSON report on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct MappingFile {
    schema: String,
    mapping_version: String,
    retrieved_on: String,
    disclaimer: String,
    frameworks: Vec<Framework>,
}

#[derive(Debug, Clone, Deserialize)]
struct Framework {
    id: String,
    name: String,
    version: String,
    document: String,
    source_url: String,
    #[serde(default)]
    source_sha256: String,
    retrieved_on: String,
    legal_status: String,
    #[serde(default)]
    source_note: String,
    provisions: Vec<Provision>,
}

#[derive(Debug, Clone, Deserialize)]
struct Provision {
    id: String,
    article: String,
    quoted_text: String,
    #[serde(default)]
    quoted_text_ar: String,
    #[serde(default)]
    proof_fields: Vec<String>,
    rule: String,
    ceiling: String,
    #[serde(default)]
    matched_rationale: String,
    unmatched_rationale: String,
    does_not_show: String,
    obligation_status: String,
    #[serde(default)]
    obligation_note: String,
}

/// Facts read from a proof that has already verified.
#[derive(Debug, Clone, Serialize)]
pub struct ProofFacts {
    pub format: String,
    pub ledger_public_key: String,
    pub key_binding: String,
    pub record_count: usize,
    pub decision_count: usize,
    pub proxy_decision_count: usize,
    pub decisions_with_arguments_digest: usize,
    pub blocked_decision_count: usize,
    pub allowed_decision_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MappingReport {
    pub schema: String,
    pub mapping_schema: String,
    pub mapping_version: String,
    pub mapping_retrieved_on: String,
    pub proof: String,
    pub proof_verified: bool,
    pub disclaimer: String,
    pub facts: ProofFacts,
    pub summary: BTreeMap<String, usize>,
    pub rows: Vec<MappingRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MappingRow {
    pub framework_id: String,
    pub framework_name: String,
    pub framework_version: String,
    pub document: String,
    pub source_url: String,
    pub source_sha256: String,
    pub source_retrieved_on: String,
    pub legal_status: String,
    pub source_note: String,
    pub provision_id: String,
    pub article: String,
    pub quoted_text: String,
    pub quoted_text_ar: String,
    pub proof_fields: Vec<String>,
    pub verdict: String,
    pub rationale: String,
    pub does_not_show: String,
    pub obligation_status: String,
    pub obligation_note: String,
}

/// Load and validate a mapping document.
pub(crate) fn load_mapping(path: Option<&Path>) -> Result<MappingFile> {
    let raw = match path {
        Some(path) => std::fs::read_to_string(path)
            .with_context(|| format!("reading mapping {}", path.display()))?,
        None => EMBEDDED_MAPPING.to_string(),
    };
    let mapping: MappingFile =
        serde_json::from_str(&raw).context("mapping file is not valid qat-control-mapping JSON")?;
    if mapping.schema != "qat-control-mapping/1" {
        bail!(
            "unsupported mapping schema {:?}; expected qat-control-mapping/1",
            mapping.schema
        );
    }
    if mapping.frameworks.is_empty() {
        bail!("mapping contains no frameworks");
    }
    for framework in &mapping.frameworks {
        if framework.provisions.is_empty() {
            bail!("framework {} has no provisions", framework.id);
        }
        for provision in &framework.provisions {
            if provision.quoted_text.trim().is_empty() || provision.article.trim().is_empty() {
                bail!(
                    "provision {} is missing quoted_text or article",
                    provision.id
                );
            }
            if !matches!(
                provision.ceiling.as_str(),
                "satisfies" | "supports_in_part" | "does_not_address"
            ) {
                bail!(
                    "provision {} has unknown ceiling {:?}",
                    provision.id,
                    provision.ceiling
                );
            }
            if !matches!(
                provision.rule.as_str(),
                "verified_hash_chain"
                    | "has_records"
                    | "has_decisions"
                    | "has_proxy_decisions"
                    | "has_argument_digests"
                    | "has_blocked_decisions"
                    | "never"
            ) {
                bail!(
                    "provision {} has unknown rule {:?}",
                    provision.id,
                    provision.rule
                );
            }
        }
    }
    Ok(mapping)
}

fn attr_str<'a>(attrs: &'a BTreeMap<String, Value>, key: &str) -> &'a str {
    attrs.get(key).and_then(Value::as_str).unwrap_or("")
}

fn decision_blocked(attrs: &BTreeMap<String, Value>) -> bool {
    if let Some(blocked) = attrs.get("blocked").and_then(Value::as_bool) {
        return blocked;
    }
    matches!(attr_str(attrs, "verdict"), "deny" | "review" | "blocked")
}

/// A proxy `tool_result` is stored as an operator-decision node, but it is the
/// child response, not the allow or deny decision.
fn is_tool_result(attrs: &BTreeMap<String, Value>) -> bool {
    attr_str(attrs, "record_type") == "tool_result"
}

/// Proxy call records carry the gate verdict. Tool-result nodes share the
/// `qat-proxy` component and are not calls.
fn is_proxy_call(attrs: &BTreeMap<String, Value>) -> bool {
    attr_str(attrs, "component") == "qat-proxy" && !is_tool_result(attrs)
}

/// Collect mapping facts from a bundle that has already verified.
pub fn facts_from_bundle(bundle: &SijillBundle, public_key: Option<&str>) -> ProofFacts {
    let mut decision_count = 0;
    let mut proxy_decision_count = 0;
    let mut decisions_with_arguments_digest = 0;
    let mut blocked_decision_count = 0;
    let mut allowed_decision_count = 0;
    for node in bundle.snapshot.nodes.values() {
        if node.kind != NodeKind::OperatorDecision || is_tool_result(&node.attributes) {
            continue;
        }
        decision_count += 1;
        if is_proxy_call(&node.attributes) {
            proxy_decision_count += 1;
            if node.attributes.get("arguments_digest").is_some() {
                decisions_with_arguments_digest += 1;
            }
        }
        if decision_blocked(&node.attributes) {
            blocked_decision_count += 1;
        } else {
            allowed_decision_count += 1;
        }
    }
    let key_binding = match public_key {
        Some(_) => "pinned".to_string(),
        None => "embedded-key-only".to_string(),
    };
    ProofFacts {
        format: bundle.format.clone(),
        ledger_public_key: bundle.ledger_public_key.clone(),
        key_binding,
        record_count: bundle.snapshot.records.len(),
        decision_count,
        proxy_decision_count,
        decisions_with_arguments_digest,
        blocked_decision_count,
        allowed_decision_count,
    }
}

fn rule_matches(rule: &str, facts: &ProofFacts) -> bool {
    match rule {
        "verified_hash_chain" => facts.record_count > 0,
        "has_records" => facts.record_count > 0,
        "has_decisions" => facts.decision_count > 0,
        "has_proxy_decisions" => facts.proxy_decision_count > 0,
        "has_argument_digests" => facts.decisions_with_arguments_digest > 0,
        "has_blocked_decisions" => facts.blocked_decision_count > 0,
        "never" => false,
        _ => false,
    }
}

/// Evaluate a loaded mapping against facts from a verified proof.
pub(crate) fn evaluate(
    mapping: &MappingFile,
    facts: &ProofFacts,
    proof_label: &str,
) -> MappingReport {
    let mut rows = Vec::new();
    let mut summary = BTreeMap::from([
        ("satisfies".to_string(), 0usize),
        ("supports_in_part".to_string(), 0usize),
        ("does_not_address".to_string(), 0usize),
    ]);
    for framework in &mapping.frameworks {
        for provision in &framework.provisions {
            let matched = rule_matches(&provision.rule, facts);
            let verdict = if matched {
                provision.ceiling.clone()
            } else {
                "does_not_address".to_string()
            };
            let rationale = if matched {
                provision.matched_rationale.clone()
            } else {
                provision.unmatched_rationale.clone()
            };
            *summary.entry(verdict.clone()).or_insert(0) += 1;
            rows.push(MappingRow {
                framework_id: framework.id.clone(),
                framework_name: framework.name.clone(),
                framework_version: framework.version.clone(),
                document: framework.document.clone(),
                source_url: framework.source_url.clone(),
                source_sha256: framework.source_sha256.clone(),
                source_retrieved_on: framework.retrieved_on.clone(),
                legal_status: framework.legal_status.clone(),
                source_note: framework.source_note.clone(),
                provision_id: provision.id.clone(),
                article: provision.article.clone(),
                quoted_text: provision.quoted_text.clone(),
                quoted_text_ar: provision.quoted_text_ar.clone(),
                proof_fields: provision.proof_fields.clone(),
                verdict,
                rationale,
                does_not_show: provision.does_not_show.clone(),
                obligation_status: provision.obligation_status.clone(),
                obligation_note: provision.obligation_note.clone(),
            });
        }
    }
    MappingReport {
        schema: REPORT_SCHEMA.to_string(),
        mapping_schema: mapping.schema.clone(),
        mapping_version: mapping.mapping_version.clone(),
        mapping_retrieved_on: mapping.retrieved_on.clone(),
        proof: proof_label.to_string(),
        proof_verified: true,
        disclaimer: mapping.disclaimer.clone(),
        facts: facts.clone(),
        summary,
        rows,
    }
}

fn verify_proof(raw: &str, public_key: Option<&str>) -> Result<SijillBundle> {
    let bundle = SijillBundle::verify_json(raw).map_err(|error| anyhow!("{error}"))?;
    bundle
        .verify_self_consistency()
        .map_err(|error| anyhow!("{error}"))?;
    if let Some(expected) = public_key {
        let expected = expected.trim().to_ascii_lowercase();
        if expected.len() != 64 || !expected.chars().all(|ch| ch.is_ascii_hexdigit()) {
            bail!("--public-key must be 64 hexadecimal characters");
        }
        if bundle.ledger_public_key.to_ascii_lowercase() != expected {
            bail!(
                "proof ledger public key {} does not match the pinned key",
                bundle.ledger_public_key
            );
        }
        bundle
            .verify_with_public_key(&expected)
            .map_err(|error| anyhow!("{error}"))?;
    }
    Ok(bundle)
}

/// Map a proof file and return the report. Fails if the proof does not verify.
pub fn map_proof(
    proof_path: &Path,
    public_key: Option<&str>,
    mapping_path: Option<&Path>,
) -> Result<MappingReport> {
    let raw = std::fs::read_to_string(proof_path)
        .with_context(|| format!("reading proof {}", proof_path.display()))?;
    let bundle = verify_proof(&raw, public_key).map_err(|error| {
        anyhow!(
            "proof {} failed offline verification: {error}",
            proof_path.display()
        )
    })?;
    let mapping = load_mapping(mapping_path)?;
    let facts = facts_from_bundle(&bundle, public_key);
    Ok(evaluate(
        &mapping,
        &facts,
        &proof_path.display().to_string(),
    ))
}

fn esc(text: &str) -> String {
    let mut output = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            other => output.push(other),
        }
    }
    output
}

fn verdict_class(verdict: &str) -> &'static str {
    match verdict {
        "satisfies" => "ok",
        "supports_in_part" => "warn",
        _ => "danger",
    }
}

/// HTML fragment for the dossier and the standalone report. No scripts.
pub fn render_html_section(report: &MappingReport) -> String {
    let mut html = String::new();
    html.push_str("<section><h2>Control mapping</h2>");
    html.push_str("<p class=\"sub\">Each row quotes a provision, names the source and version, and says whether this verified proof supports the provision in part or does not address it. A partial row is not a finding of compliance.</p>");
    let _ = write!(
        html,
        "<p class=\"note\"><strong>Limit.</strong> {}</p>",
        esc(&report.disclaimer)
    );
    let _ = write!(
        html,
        "<p class=\"sub\">Mapping {} retrieved {}. Key binding: <code>{}</code>. Decisions: {} · proxy decisions: {} · argument digests: {} · blocked: {}.</p>",
        esc(&report.mapping_version),
        esc(&report.mapping_retrieved_on),
        esc(&report.facts.key_binding),
        report.facts.decision_count,
        report.facts.proxy_decision_count,
        report.facts.decisions_with_arguments_digest,
        report.facts.blocked_decision_count
    );
    html.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Provision</th><th>Quoted text</th><th>Proof fields</th><th>Verdict</th><th>What the proof does not show</th></tr></thead><tbody>");
    for row in &report.rows {
        let _ = write!(
            html,
            "<tr><td><strong>{}</strong><br><span class=\"muted\">{}</span><br><code>{}</code><br><span class=\"muted\">{} · retrieved {}</span><br><span class=\"muted\">{}</span></td>",
            esc(&row.article),
            esc(&row.framework_name),
            esc(&row.framework_version),
            esc(&row.document),
            esc(&row.source_retrieved_on),
            esc(&row.obligation_status)
        );
        let _ = write!(html, "<td>{}</td>", esc(&row.quoted_text));
        if !row.quoted_text_ar.is_empty() {
            // The Arabic cell is appended inside the quote cell.
            html.truncate(html.len() - 5);
            let _ = write!(
                html,
                "<br><span lang=\"ar\" dir=\"rtl\">{}</span></td>",
                esc(&row.quoted_text_ar)
            );
        }
        let fields = if row.proof_fields.is_empty() {
            "none in this proof".to_string()
        } else {
            row.proof_fields.join(", ")
        };
        let _ = write!(
            html,
            "<td><code>{}</code></td><td><span class=\"tag {}\">{}</span><div class=\"why\">{}</div><div class=\"why\">{}</div></td><td>{}</td></tr>",
            esc(&fields),
            verdict_class(&row.verdict),
            esc(&row.verdict),
            esc(&row.rationale),
            esc(&row.obligation_note),
            esc(&row.does_not_show)
        );
    }
    html.push_str("</tbody></table></div></section>");
    html
}

/// Standalone self-contained HTML document.
pub fn render_html_document(report: &MappingReport) -> String {
    let mut html = String::new();
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    html.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">");
    html.push_str("<title>QAT control mapping</title><style>");
    html.push_str("body{font-family:sans-serif;margin:24px;color:#122;line-height:1.45} table{border-collapse:collapse;width:100%;font-size:13px} th,td{border:1px solid #ccd;padding:8px;vertical-align:top;text-align:left} .muted,.why{color:#456;font-size:12px} .note{border-left:3px solid #c90;padding:8px 12px;background:#fff8e6} .tag{font-family:monospace;font-size:12px} code{font-family:monospace;font-size:12px}");
    html.push_str("</style></head><body><main>");
    html.push_str("<h1>Control mapping</h1>");
    let _ = write!(
        html,
        "<p>Proof <code>{}</code> verified offline. This page loads no network resources.</p>",
        esc(&report.proof)
    );
    html.push_str(&render_html_section(report));
    html.push_str("</main></body></html>\n");
    html
}

fn print_human(report: &MappingReport) {
    println!(
        "control mapping {} · proof {} · key {}",
        report.mapping_version, report.proof, report.facts.key_binding
    );
    println!(
        "satisfies {} · supports_in_part {} · does_not_address {}",
        report.summary.get("satisfies").copied().unwrap_or(0),
        report.summary.get("supports_in_part").copied().unwrap_or(0),
        report.summary.get("does_not_address").copied().unwrap_or(0)
    );
    for row in &report.rows {
        println!("{} | {} | {}", row.verdict, row.provision_id, row.article);
    }
    println!("{}", report.disclaimer);
}

/// Run `qat controls`.
pub fn run_controls(args: &ControlsArgs) -> Result<()> {
    let report = map_proof(
        &args.proof,
        args.public_key.as_deref(),
        args.mapping.as_deref(),
    )?;
    let json = serde_json::to_string_pretty(&report).context("serializing control mapping")?;
    if let Some(path) = &args.out {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
        }
        std::fs::write(path, json.as_bytes())
            .with_context(|| format!("writing {}", path.display()))?;
    }
    if let Some(path) = &args.html {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
        }
        let html = render_html_document(&report);
        std::fs::write(path, html.as_bytes())
            .with_context(|| format!("writing {}", path.display()))?;
    }
    if args.json {
        println!("{json}");
    } else {
        print_human(&report);
        if let Some(path) = &args.out {
            println!("wrote {}", path.display());
        }
        if let Some(path) = &args.html {
            println!("wrote {}", path.display());
        }
    }
    Ok(())
}

/// Build the dossier section from an already verified bundle.
pub fn dossier_section(bundle: &SijillBundle) -> Result<String> {
    let mapping = load_mapping(None)?;
    let facts = facts_from_bundle(bundle, None);
    let report = evaluate(&mapping, &facts, "verified proof");
    Ok(render_html_section(&report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_proof_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/wasm/sample.qat-proof")
    }

    #[test]
    fn embedded_mapping_loads_and_never_claims_satisfies() {
        let mapping = load_mapping(None).expect("embedded mapping");
        assert_eq!(mapping.retrieved_on, "2026-12-20");
        let mut saw_cbj = false;
        let mut saw_aiuc_optional = false;
        let mut saw_eu_date = false;
        for framework in &mapping.frameworks {
            assert!(!framework.version.is_empty(), "{}", framework.id);
            assert!(!framework.retrieved_on.is_empty(), "{}", framework.id);
            for provision in &framework.provisions {
                assert_ne!(provision.ceiling, "satisfies", "{}", provision.id);
                if provision.id == "cbj-4.2-tamper-evident-logs" {
                    saw_cbj = provision.quoted_text.contains("tamper-evident")
                        && provision.quoted_text_ar.contains("للتلاعب");
                }
                if provision.id == "aiuc-e015.4" {
                    saw_aiuc_optional = provision.obligation_status == "optional-evidence";
                }
                if provision.id == "eu-ai-act-art-12-1" {
                    saw_eu_date = provision.obligation_note.contains("2 December 2027")
                        && provision.quoted_text.contains("automatic recording")
                        && !provision
                            .quoted_text
                            .to_ascii_lowercase()
                            .contains("tamper");
                }
            }
        }
        assert!(saw_cbj, "CBJ tamper-evident quotation missing");
        assert!(saw_aiuc_optional, "AIUC-1 E015.4 must be marked optional");
        assert!(saw_eu_date, "EU AI Act row must carry the deferred date");
    }

    #[test]
    fn sample_proof_maps_partial_rows_and_does_not_satisfy() {
        let report = map_proof(&sample_proof_path(), None, None).expect("map sample");
        assert!(report.proof_verified);
        assert_eq!(report.facts.key_binding, "embedded-key-only");
        assert_eq!(report.summary.get("satisfies").copied().unwrap_or(0), 0);
        let tamper = report
            .rows
            .iter()
            .find(|row| row.provision_id == "cbj-4.2-tamper-evident-logs")
            .expect("cbj row");
        assert_eq!(tamper.verdict, "supports_in_part");
        assert!(tamper.does_not_show.contains("secure storage"));
        let digest = report
            .rows
            .iter()
            .find(|row| row.provision_id == "aiuc-e015.2")
            .expect("e015.2");
        assert_eq!(
            digest.verdict, "does_not_address",
            "sample proof has no arguments_digest"
        );
        let retention = report
            .rows
            .iter()
            .find(|row| row.provision_id == "eu-ai-act-art-19-1")
            .expect("art 19");
        assert_eq!(retention.verdict, "does_not_address");
        assert!(
            retention.obligation_note.contains("not yet in application")
                || retention.obligation_status == "not-yet-in-application"
        );
    }

    #[test]
    fn replacement_mapping_changes_the_verdict() {
        let dir = std::env::temp_dir().join(format!("qat-mapping-override-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mapping.json");
        let custom = r#"{
          "schema": "qat-control-mapping/1",
          "mapping_version": "test",
          "retrieved_on": "2026-12-20",
          "disclaimer": "test mapping",
          "frameworks": [{
            "id": "test",
            "name": "Test",
            "version": "0",
            "document": "test",
            "source_url": "https://example.invalid/test",
            "retrieved_on": "2026-12-20",
            "legal_status": "test",
            "provisions": [{
              "id": "always-gap",
              "article": "T1",
              "quoted_text": "A quoted sentence.",
              "rule": "never",
              "ceiling": "supports_in_part",
              "unmatched_rationale": "The replacement mapping forces this gap.",
              "does_not_show": "Everything.",
              "obligation_status": "test"
            }]
          }]
        }"#;
        std::fs::write(&path, custom).unwrap();
        let report = map_proof(&sample_proof_path(), None, Some(&path)).expect("override");
        assert_eq!(report.rows.len(), 1);
        assert_eq!(report.rows[0].verdict, "does_not_address");
        assert!(report.rows[0]
            .rationale
            .contains("replacement mapping forces this gap"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_proof_is_rejected_before_mapping() {
        let raw = std::fs::read_to_string(sample_proof_path()).unwrap();
        let tampered = raw.replacen("operator approved", "operator rejected", 1);
        assert_ne!(raw, tampered);
        let dir = std::env::temp_dir().join(format!("qat-mapping-tamper-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tampered.qat-proof");
        std::fs::write(&path, tampered).unwrap();
        let error = map_proof(&path, None, None).expect_err("tamper must fail");
        let message = format!("{error:#}");
        assert!(message.contains("failed offline verification"), "{message}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn html_report_is_self_contained_and_escapes_quotes() {
        let report = map_proof(&sample_proof_path(), None, None).unwrap();
        let html = render_html_document(&report);
        assert!(html.contains("Control mapping"));
        assert!(html.contains("tamper-evident"));
        assert!(html.contains("supports_in_part"));
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("src="));
        // Source URLs may appear as text. The page must not load them.
        assert!(!html.contains("<link"));
        assert!(!html.contains("@import"));
    }

    #[test]
    fn pinned_key_mismatch_fails() {
        let error = map_proof(
            &sample_proof_path(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            None,
        )
        .expect_err("wrong pin");
        let message = format!("{error:#}");
        assert!(
            message.contains("does not match the pinned key"),
            "{message}"
        );
    }

    fn decision_node(
        id: &str,
        attributes: BTreeMap<String, Value>,
    ) -> qat_core_lib::ledger::LedgerNode {
        qat_core_lib::ledger::LedgerNode {
            id: id.to_string(),
            kind: NodeKind::OperatorDecision,
            label: id.to_string(),
            attributes,
            evidence: qat_core_lib::ledger::EvidenceClass::Observed,
            parents: Vec::new(),
            sequence: 1,
            created_at_us: 0,
            blake3: id.to_string(),
            sha256: id.to_string(),
            signature: String::new(),
            public_key: String::new(),
        }
    }

    fn bundle_with(nodes: Vec<qat_core_lib::ledger::LedgerNode>) -> SijillBundle {
        let mut indexed = BTreeMap::new();
        for node in nodes {
            indexed.insert(node.id.clone(), node);
        }
        SijillBundle {
            format: "qat-sijill/1".to_string(),
            issued_at_us: 0,
            ledger_public_key: "00".to_string(),
            snapshot: qat_core_lib::ledger::Snapshot {
                as_of_us: 0,
                head: String::new(),
                records: Vec::new(),
                nodes: indexed,
                edges: BTreeMap::new(),
            },
            bundle_hash: String::new(),
            signature: String::new(),
        }
    }

    #[test]
    fn tool_result_nodes_are_not_counted_as_decisions() {
        let mut allow = BTreeMap::new();
        allow.insert(
            "component".to_string(),
            Value::String("qat-proxy".to_string()),
        );
        allow.insert("blocked".to_string(), Value::Bool(false));
        allow.insert("verdict".to_string(), Value::String("allow".to_string()));
        allow.insert(
            "arguments_digest".to_string(),
            serde_json::json!({"blake3": "aa", "sha256": "bb"}),
        );

        let mut blocked = BTreeMap::new();
        blocked.insert(
            "component".to_string(),
            Value::String("qat-proxy".to_string()),
        );
        blocked.insert("blocked".to_string(), Value::Bool(true));
        blocked.insert("verdict".to_string(), Value::String("deny".to_string()));

        let mut tool_result = BTreeMap::new();
        tool_result.insert(
            "component".to_string(),
            Value::String("qat-proxy".to_string()),
        );
        tool_result.insert(
            "record_type".to_string(),
            Value::String("tool_result".to_string()),
        );
        tool_result.insert("status".to_string(), Value::String("ok".to_string()));

        let facts = facts_from_bundle(
            &bundle_with(vec![
                decision_node("allow", allow),
                decision_node("deny", blocked),
                decision_node("result", tool_result),
            ]),
            None,
        );

        assert_eq!(facts.decision_count, 2);
        assert_eq!(facts.proxy_decision_count, 2);
        assert_eq!(facts.allowed_decision_count, 1);
        assert_eq!(facts.blocked_decision_count, 1);
    }

    #[test]
    fn argument_digests_count_only_proxy_call_records() {
        let mut proxy_call = BTreeMap::new();
        proxy_call.insert(
            "component".to_string(),
            Value::String("qat-proxy".to_string()),
        );
        proxy_call.insert("blocked".to_string(), Value::Bool(false));
        proxy_call.insert("verdict".to_string(), Value::String("allow".to_string()));
        proxy_call.insert(
            "arguments_digest".to_string(),
            serde_json::json!({"blake3": "aa", "sha256": "bb"}),
        );

        let mut other_decision = BTreeMap::new();
        other_decision.insert(
            "arguments_digest".to_string(),
            serde_json::json!({"blake3": "cc", "sha256": "dd"}),
        );
        other_decision.insert("blocked".to_string(), Value::Bool(false));

        let mut tool_result = BTreeMap::new();
        tool_result.insert(
            "component".to_string(),
            Value::String("qat-proxy".to_string()),
        );
        tool_result.insert(
            "record_type".to_string(),
            Value::String("tool_result".to_string()),
        );
        tool_result.insert(
            "arguments_digest".to_string(),
            serde_json::json!({"blake3": "ee", "sha256": "ff"}),
        );

        let facts = facts_from_bundle(
            &bundle_with(vec![
                decision_node("proxy", proxy_call),
                decision_node("manual", other_decision),
                decision_node("result", tool_result),
            ]),
            None,
        );

        assert_eq!(facts.decisions_with_arguments_digest, 1);
        assert_eq!(facts.decision_count, 2);
    }
}
