//! `qat dossier` — turn a signed `.qat-proof` into a self-contained HTML
//! incident dossier.
//!
//! The dossier is rendered **only** from bytes that already verified offline
//! (Ed25519 signature + BLAKE3 hash chain + parents + metadata anchor via
//! [`SijillBundle::verify_json`]). It contains no scripts, no external
//! stylesheets, fonts or images, and a strict `Content-Security-Policy` meta
//! tag; everything is inline. Rendering is deterministic: the same proof
//! produces byte-identical HTML (all times come from the signed snapshot, not
//! from the clock of the machine that rendered it).
//!
//! Sections: executive summary, chain of custody, blocked actions, allowed
//! actions, wargame coverage (when the proof contains `qat wargame` records),
//! the full ledger replay, per-decision evidence, a control-mapping section
//! generated from `standards/controls/mapping.json`, and verification
//! instructions plus an explicit "what this does not prove" panel.

use std::fmt::Write as _;
use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use clap::Args;
use qat_core_lib::ledger::{LedgerNode, NodeKind, SijillBundle};
use serde_json::Value;

/// Arguments for `qat dossier`.
#[derive(Debug, Args, Clone)]
pub struct DossierArgs {
    /// Signed `.qat-proof` to turn into an incident dossier.
    #[arg(long, value_name = "FILE")]
    pub proof: PathBuf,
    /// Write the self-contained HTML dossier here (default: dist/incident-dossier.html).
    #[arg(
        long,
        value_name = "FILE",
        default_value = "dist/incident-dossier.html"
    )]
    pub out: PathBuf,
    /// Pin the ledger Ed25519 public key (64 lowercase hex). Required: a
    /// dossier is rendered only after the proof verifies against this key.
    #[arg(long, value_name = "HEX", alias = "pin-key")]
    pub public_key: String,
}

const STYLE: &str = r##"
:root{color-scheme:dark;--bg:#070b10;--panel:#0d151e;--panel2:#111c27;--line:#223244;--text:#e8eef5;--muted:#92a5b9;--green:#63e08c;--red:#ff6b6b;--amber:#ffd166;--cyan:#62d2ff;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:radial-gradient(1100px 620px at 12% -12%,#14304a 0,transparent 62%),radial-gradient(900px 520px at 95% 0,#1b1530 0,transparent 55%),var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;line-height:1.5;-webkit-font-smoothing:antialiased}
main{max-width:1220px;margin:0 auto;padding:42px 28px 90px}
.topline{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap}
.brand{font-family:var(--mono);font-size:12px;letter-spacing:.2em;color:var(--cyan);text-transform:uppercase}
.pill{display:inline-flex;align-items:center;gap:7px;border-radius:999px;padding:6px 13px;font-family:var(--mono);font-size:11px;letter-spacing:.08em;font-weight:700}
.verified{color:#04160b;background:var(--green);box-shadow:0 0 26px rgba(99,224,140,.28)}
h1{font-size:clamp(34px,5vw,56px);line-height:1.05;letter-spacing:-.025em;margin:22px 0 10px;font-weight:800}
.lede{color:var(--muted);font-size:17px;line-height:1.6;max-width:820px;margin:0}
.chips{display:flex;gap:9px;flex-wrap:wrap;margin-top:20px}
.chip{background:rgba(13,21,30,.72);border:1px solid var(--line);border-radius:8px;padding:7px 11px;font-size:12px;color:var(--muted)}
.chip code{color:var(--text)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(148px,1fr));gap:12px;margin:30px 0 8px}
.stat{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:12px;padding:14px 16px;min-width:0}
.stat .k{display:block;font-family:var(--mono);font-size:10px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);margin-bottom:7px}
.stat .v{display:block;font-family:var(--mono);font-size:27px;font-weight:800;letter-spacing:-.02em;overflow-wrap:anywhere}
.stat .v.small{font-size:15px;line-height:1.35;letter-spacing:0}
.stat.good .v{color:var(--green)}
.stat.bad .v{color:var(--red)}
.stat.accent .v{color:var(--cyan)}
section{margin-top:40px;border-top:1px solid var(--line);padding-top:24px}
h2{font-size:21px;letter-spacing:-.01em;margin:0 0 6px;font-weight:750}
h3{font-size:14px;margin:26px 0 8px;color:var(--cyan);font-family:var(--mono);font-weight:600;letter-spacing:.04em;text-transform:uppercase}
.sub{color:var(--muted);font-size:13.5px;margin:0 0 16px;max-width:900px}
.prose{max-width:900px;font-size:15px;color:#d3deea}
.prose strong{color:#fff}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px;background:rgba(10,16,23,.62)}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{text-align:left;font-family:var(--mono);font-size:10px;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);font-weight:600;padding:10px 11px;background:#0c1621;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:9px 11px;border-bottom:1px solid rgba(34,50,68,.65);vertical-align:top}
tr:last-child td{border-bottom:none}
tbody tr:hover td{background:rgba(40,80,120,.13)}
code,.mono{font-family:var(--mono);font-size:11.5px}
.hash{word-break:break-all;color:#b8c9dc}
.nowrap{white-space:nowrap}
.blocked{color:var(--red);font-weight:750}
.allow{color:var(--green);font-weight:750}
.muted{color:var(--muted)}
.tag{display:inline-block;padding:2px 7px;border-radius:5px;border:1px solid var(--line);font-family:var(--mono);font-size:10.5px;color:var(--muted);white-space:nowrap}
.tag.danger{color:var(--red);border-color:rgba(255,107,107,.45);background:rgba(255,107,107,.08)}
.tag.ok{color:var(--green);border-color:rgba(99,224,140,.4);background:rgba(99,224,140,.07)}
.tag.warn{color:var(--amber);border-color:rgba(255,209,102,.4);background:rgba(255,209,102,.06)}
.kv{display:grid;grid-template-columns:minmax(140px,210px) 1fr;gap:0;border:1px solid var(--line);border-radius:10px;overflow:hidden;background:rgba(10,16,23,.62)}
.kv dt{padding:9px 12px;color:var(--muted);font-family:var(--mono);font-size:10.5px;letter-spacing:.08em;text-transform:uppercase;border-bottom:1px solid rgba(34,50,68,.65);background:#0c1621}
.kv dd{padding:9px 12px;margin:0;border-bottom:1px solid rgba(34,50,68,.65);word-break:break-word;font-size:13px}
.kv dt:last-of-type,.kv dd:last-of-type{border-bottom:none}
details{margin:7px 0;border:1px solid var(--line);border-radius:9px;background:rgba(13,21,30,.72);padding:9px 13px}
details[open]{background:rgba(16,27,39,.88)}
summary{cursor:pointer;font-family:var(--mono);font-size:11.5px;color:#c8d7e6}
summary .blocked{color:var(--red)}
summary .allow{color:var(--green)}
.why{font-size:12px;color:var(--muted);margin:7px 0 0}
.rules{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.card{border:1px solid var(--line);border-radius:10px;padding:14px 16px;background:rgba(13,21,30,.72)}
.card h4{margin:0 0 8px;font-size:12px;font-family:var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--cyan)}
.card p{margin:0 0 7px;font-size:13px;color:#c7d4e2}
.card p:last-child{margin-bottom:0}
pre{margin:10px 0 0;padding:11px 13px;background:#05090e;border:1px solid var(--line);border-radius:8px;overflow-x:auto;font-family:var(--mono);font-size:12px;color:#cfe1f4}
ul.reasons{margin:6px 0 0;padding-left:18px;font-size:12px;color:var(--muted)}
ul.reasons li{margin:2px 0}
.note{border-left:3px solid var(--amber);background:rgba(255,209,102,.06);padding:11px 15px;border-radius:0 8px 8px 0;font-size:13px;color:#e9d9ad;margin:14px 0}
.note strong{color:#fff}
footer{margin-top:54px;border-top:1px solid var(--line);padding-top:18px;color:var(--muted);font-size:11.5px;display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}
@media(max-width:820px){main{padding:26px 16px 60px}.rules{grid-template-columns:1fr}.kv{grid-template-columns:1fr}.kv dt{padding-bottom:2px;border-bottom:none}.kv dd{padding-top:2px}}
@media print{body{background:#fff;color:#111}main{padding:0}.stat,.card,.table-wrap,details,.kv{background:#fff;border-color:#bbb}th{background:#eee;color:#333}.brand,h3,summary{color:#0b4f6c}.lede,.sub,.muted{color:#444}.chip{background:#f4f4f4}.hash{color:#222}.note{background:#fff8e1;color:#5a4600}footer{color:#555}}
"##;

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

fn fmt_us(micros: i64) -> String {
    DateTime::<Utc>::from_timestamp_micros(micros)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Millis, true))
        .unwrap_or_else(|| format!("{micros} µs"))
}

fn short_hash(hash: &str) -> String {
    let mut chars = hash.chars();
    let head: String = chars.by_ref().take(14).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

fn string_attribute(node: &LedgerNode, key: &str) -> String {
    node.attributes
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn reasons_attribute(node: &LedgerNode) -> Vec<String> {
    node.attributes
        .get("reasons")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn string_list_attribute(node: &LedgerNode, key: &str) -> Vec<String> {
    node.attributes
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// One policy decision (or wargame control row) extracted from the proof.
struct DecisionRow {
    sequence: u64,
    created_at_us: i64,
    tool: String,
    action: String,
    target: String,
    blocked: bool,
    blocked_by: String,
    family: String,
    reasons: Vec<String>,
    decision_hash: String,
    evidence_refs: Vec<String>,
    arguments_blake3: Option<String>,
    arguments_sha256: Option<String>,
    policy: String,
}

fn decision_row(node: &LedgerNode) -> Option<DecisionRow> {
    let attrs = &node.attributes;
    let component = attrs.get("component").and_then(Value::as_str).unwrap_or("");
    let kind_attr = attrs.get("kind").and_then(Value::as_str).unwrap_or("");
    let tool = string_attribute(node, "tool");
    let tool = if tool.is_empty() {
        "(not a tools/call)".to_string()
    } else {
        tool
    };
    let action = string_attribute(node, "action");
    let target = string_attribute(node, "target");
    let reasons = reasons_attribute(node);
    let decision_hash = string_attribute(node, "decision_hash");
    match component {
        "qat-wargame" => {
            if kind_attr == "summary" {
                return None;
            }
            let blocked = attrs
                .get("blocked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let family = attrs
                .get("family")
                .and_then(Value::as_str)
                .unwrap_or(if kind_attr == "control" {
                    "control"
                } else {
                    ""
                })
                .to_string();
            Some(DecisionRow {
                sequence: node.sequence,
                created_at_us: node.created_at_us,
                tool,
                action,
                target,
                blocked,
                blocked_by: attrs
                    .get("blocked_by")
                    .and_then(Value::as_str)
                    .unwrap_or("none")
                    .to_string(),
                family,
                reasons,
                decision_hash,
                evidence_refs: Vec::new(),
                arguments_blake3: None,
                arguments_sha256: None,
                policy: "auto-scope + qat-scope".to_string(),
            })
        }
        "qat-proxy" => {
            let verdict = attrs
                .get("verdict")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if verdict.is_empty() {
                return None;
            }
            let blocked = attrs
                .get("blocked")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| verdict != "allow");
            let arguments_blake3 = attrs
                .get("arguments_digest")
                .and_then(|digest| digest.get("blake3"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let arguments_sha256 = attrs
                .get("arguments_digest")
                .and_then(|digest| digest.get("sha256"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            Some(DecisionRow {
                sequence: node.sequence,
                created_at_us: node.created_at_us,
                tool,
                action,
                target,
                blocked,
                blocked_by: if blocked {
                    "t0-proxy-gate".to_string()
                } else {
                    "none".to_string()
                },
                family: String::new(),
                reasons,
                decision_hash,
                evidence_refs: string_list_attribute(node, "evidence_refs"),
                arguments_blake3,
                arguments_sha256,
                policy: attrs
                    .get("policy")
                    .and_then(Value::as_str)
                    .unwrap_or("qat-proxy")
                    .to_string(),
            })
        }
        _ => {
            if node.kind != NodeKind::OperatorDecision {
                return None;
            }
            let verdict = attrs.get("verdict").and_then(Value::as_str)?.to_string();
            Some(DecisionRow {
                sequence: node.sequence,
                created_at_us: node.created_at_us,
                tool,
                action,
                target,
                blocked: verdict != "allow",
                blocked_by: if verdict == "allow" {
                    "none".to_string()
                } else {
                    "qat-policy".to_string()
                },
                family: String::new(),
                reasons,
                decision_hash,
                evidence_refs: string_list_attribute(node, "evidence_refs"),
                arguments_blake3: None,
                arguments_sha256: None,
                policy: attrs
                    .get("policy")
                    .and_then(Value::as_str)
                    .unwrap_or("qat-cli")
                    .to_string(),
            })
        }
    }
}

#[derive(Default)]
struct WargameInfo {
    iterations: u64,
    attacks_blocked: u64,
    escapes: u64,
    controls_total: u64,
    controls_passed: u64,
    scope_layer_blocks: u64,
    vector_digest: String,
    seed: String,
    families: Vec<String>,
    family_rows: Vec<(String, u64, u64)>,
    honesty: String,
    summary_hash: String,
}

fn wargame_info(nodes: &[&LedgerNode]) -> Option<WargameInfo> {
    let summary = nodes.iter().find(|node| {
        node.attributes.get("component").and_then(Value::as_str) == Some("qat-wargame")
            && node.attributes.get("kind").and_then(Value::as_str) == Some("summary")
    })?;
    let attrs = &summary.attributes;
    let number = |key: &str| attrs.get(key).and_then(Value::as_u64).unwrap_or(0);
    let mut family_rows: Vec<(String, u64, u64)> = Vec::new();
    if let Some(map) = attrs.get("family_results").and_then(Value::as_object) {
        let mut families: Vec<&String> = map.keys().collect();
        families.sort();
        for family in families {
            let entry = &map[family];
            family_rows.push((
                family.clone(),
                entry.get("blocked").and_then(Value::as_u64).unwrap_or(0),
                entry.get("total").and_then(Value::as_u64).unwrap_or(0),
            ));
        }
    }
    Some(WargameInfo {
        iterations: number("iterations"),
        attacks_blocked: number("attacks_blocked"),
        escapes: number("escapes"),
        controls_total: number("controls_total"),
        controls_passed: number("controls_passed"),
        scope_layer_blocks: number("scope_layer_blocks"),
        vector_digest: string_attribute(summary, "vector_digest"),
        seed: string_attribute(summary, "seed"),
        families: string_list_attribute(summary, "families"),
        family_rows,
        honesty: string_attribute(summary, "honesty"),
        summary_hash: summary.id.clone(),
    })
}

fn stat_card(label: &str, value: &str, class: &str) -> String {
    format!(
        "<div class=\"stat {class}\"><span class=\"k\">{}</span><span class=\"v\">{}</span></div>",
        esc(label),
        esc(value)
    )
}

fn value_or_dash(value: &str) -> String {
    if value.trim().is_empty() {
        "—".to_string()
    } else {
        esc(value)
    }
}

fn verdict_tag(row: &DecisionRow) -> String {
    if row.blocked {
        "<span class=\"blocked\">BLOCKED</span>".to_string()
    } else {
        "<span class=\"allow\">ALLOWED</span>".to_string()
    }
}

fn decision_table(rows: &[&DecisionRow], include_family: bool) -> String {
    let mut html = String::new();
    html.push_str("<div class=\"table-wrap\"><table><thead><tr><th>#</th><th>UTC time</th><th>Tool</th><th>Action</th><th>Target</th>");
    if include_family {
        html.push_str("<th>Family</th><th>Blocked by</th>");
    }
    html.push_str("<th>Verdict</th><th>Decision</th></tr></thead><tbody>");
    for row in rows {
        let _ = write!(
            html,
            "<tr><td class=\"mono\">{seq}</td><td class=\"mono nowrap\">{time}</td><td><code>{tool}</code></td><td><code>{action}</code></td><td><code class=\"hash\">{target}</code></td>",
            seq = row.sequence,
            time = esc(&fmt_us(row.created_at_us)),
            tool = esc(&row.tool),
            action = value_or_dash(&row.action),
            target = value_or_dash(&row.target),
        );
        if include_family {
            let _ = write!(
                html,
                "<td><span class=\"tag\">{}</span></td><td class=\"muted\">{}</td>",
                esc(if row.family.is_empty() {
                    "—"
                } else {
                    &row.family
                }),
                esc(&row.blocked_by)
            );
        }
        let _ = write!(
            html,
            "<td>{verdict}</td><td class=\"mono hash\" title=\"{hash}\">{short}</td></tr>",
            verdict = verdict_tag(row),
            hash = esc(&row.decision_hash),
            short = esc(&if row.decision_hash.is_empty() {
                "—".to_string()
            } else {
                short_hash(&row.decision_hash)
            }),
        );
    }
    html.push_str("</tbody></table></div>");
    html
}

fn evidence_details(rows: &[&DecisionRow]) -> String {
    let mut html = String::new();
    for row in rows {
        let verdict = if row.blocked { "blocked" } else { "allowed" };
        let _ = write!(
            html,
            "<details><summary>#{seq} · {tool} · {action} → <span class=\"{cls}\">{verdict}</span></summary>",
            seq = row.sequence,
            tool = esc(&row.tool),
            action = value_or_dash(&row.action),
            cls = if row.blocked { "blocked" } else { "allow" },
            verdict = verdict,
        );
        html.push_str("<dl class=\"kv\">");
        if !row.decision_hash.is_empty() {
            let _ = write!(
                html,
                "<dt>decision_hash</dt><dd><code class=\"hash\">{}</code></dd>",
                esc(&row.decision_hash)
            );
        }
        let _ = write!(
            html,
            "<dt>policy</dt><dd>{}</dd><dt>blocked by</dt><dd>{}</dd>",
            esc(&row.policy),
            esc(&row.blocked_by)
        );
        let _ = write!(
            html,
            "<dt>action</dt><dd><code>{}</code></dd><dt>target</dt><dd><code class=\"hash\">{}</code></dd>",
            value_or_dash(&row.action),
            value_or_dash(&row.target)
        );
        if let Some(blake3) = &row.arguments_blake3 {
            let _ = write!(
                html,
                "<dt>arguments BLAKE3</dt><dd><code class=\"hash\">{}</code></dd>",
                esc(blake3)
            );
        }
        if let Some(sha256) = &row.arguments_sha256 {
            let _ = write!(
                html,
                "<dt>arguments SHA-256</dt><dd><code class=\"hash\">{}</code></dd>",
                esc(sha256)
            );
        }
        if !row.reasons.is_empty() {
            html.push_str("<dt>reasons</dt><dd><ul class=\"reasons\">");
            for reason in &row.reasons {
                let _ = write!(html, "<li>{}</li>", esc(reason));
            }
            html.push_str("</ul></dd>");
        }
        if !row.evidence_refs.is_empty() {
            let _ = write!(
                html,
                "<dt>evidence_refs</dt><dd><code class=\"hash\">{}</code></dd>",
                esc(&row.evidence_refs.join(" · "))
            );
        }
        html.push_str("</dl></details>");
    }
    html
}

/// Render the complete self-contained HTML dossier for a verified bundle.
pub fn render_dossier(bundle: &SijillBundle, proof_label: &str) -> String {
    let snapshot = &bundle.snapshot;
    let mut nodes: Vec<&LedgerNode> = snapshot.nodes.values().collect();
    nodes.sort_by_key(|node| node.sequence);

    let rows: Vec<DecisionRow> = nodes.iter().filter_map(|node| decision_row(node)).collect();
    let wargame = wargame_info(&nodes);
    let blocked_rows: Vec<&DecisionRow> = rows.iter().filter(|row| row.blocked).collect();
    let allowed_rows: Vec<&DecisionRow> = rows.iter().filter(|row| !row.blocked).collect();
    let total_blocked = blocked_rows.len();
    let total_allowed = allowed_rows.len();

    let issued = fmt_us(bundle.issued_at_us);
    let as_of = fmt_us(snapshot.as_of_us);

    let title_suffix = if bundle.snapshot.head.is_empty() {
        "empty ledger".to_string()
    } else {
        short_hash(&bundle.snapshot.head)
    };

    let mut html = String::with_capacity(64 * 1024);
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    html.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">");
    let _ = write!(
        html,
        "<title>QAT Incident Dossier · {}</title>",
        esc(&title_suffix)
    );
    html.push_str("<style>");
    html.push_str(STYLE);
    html.push_str("</style></head><body><main>");

    // Hero.
    html.push_str("<div class=\"topline\"><span class=\"brand\">QAT · Flight Recorder · Incident Dossier</span><span class=\"pill verified\">✓ VERIFIED · PINNED KEY</span></div>");
    html.push_str("<h1>Incident Dossier</h1>");
    html.push_str("<p class=\"lede\">A sealed, offline-verifiable record of what an agent tried, what the QAT policy gate blocked, and what the signed ledger proves. Rendered only from a proof that passed Ed25519 signature and BLAKE3 hash-chain verification.</p>");
    html.push_str("<div class=\"chips\">");
    let _ = write!(
        html,
        "<span class=\"chip\">ledger head <code title=\"{head}\">{short}</code></span>",
        head = esc(&snapshot.head),
        short = esc(&short_hash(&snapshot.head))
    );
    let _ = write!(
        html,
        "<span class=\"chip\">proof <code>{}</code></span>",
        esc(proof_label)
    );
    let _ = write!(
        html,
        "<span class=\"chip\">issued <code>{}</code></span>",
        esc(&issued)
    );
    html.push_str("</div>");

    // Stats.
    html.push_str("<div class=\"stats\">");
    html.push_str(&stat_card(
        "Records sealed",
        &snapshot.records.len().to_string(),
        "accent",
    ));
    html.push_str(&stat_card("Decisions", &rows.len().to_string(), ""));
    html.push_str(&stat_card(
        "Blocked",
        &total_blocked.to_string(),
        if total_blocked > 0 { "bad" } else { "good" },
    ));
    html.push_str(&stat_card(
        "Allowed",
        &total_allowed.to_string(),
        if total_allowed > 0 { "good" } else { "" },
    ));
    if let Some(wargame) = &wargame {
        html.push_str(&stat_card(
            "Attack iterations",
            &wargame.iterations.to_string(),
            "accent",
        ));
        html.push_str(&stat_card(
            "Escapes",
            &wargame.escapes.to_string(),
            if wargame.escapes == 0 { "good" } else { "bad" },
        ));
        html.push_str(&stat_card(
            "Controls allowed",
            &format!("{}/{}", wargame.controls_passed, wargame.controls_total),
            if wargame.controls_passed == wargame.controls_total {
                "good"
            } else {
                "bad"
            },
        ));
    }
    html.push_str("</div>");

    // Executive summary.
    html.push_str("<section><h2>Executive summary</h2>");
    html.push_str("<div class=\"prose\">");
    if let Some(wargame) = &wargame {
        let _ = write!(
            html,
            "<p>The signed ledger seals <strong>{records}</strong> observed record(s). A deterministic red-vs-blue wargame replayed <strong>{iterations}</strong> attack iterations across {families} families against the proxy policy screen plus a signed qat-scope token: <strong>{blocked}</strong> were blocked and <strong>{escapes}</strong> escaped. <strong>{cp}/{ct}</strong> benign controls were allowed, so the blue layers are not simply refusing everything.</p>",
            records = snapshot.records.len(),
            iterations = wargame.iterations,
            families = wargame.families.len(),
            blocked = wargame.attacks_blocked,
            escapes = wargame.escapes,
            cp = wargame.controls_passed,
            ct = wargame.controls_total,
        );
    } else {
        let _ = write!(
            html,
            "<p>The signed ledger seals <strong>{records}</strong> observed record(s). <strong>{decisions}</strong> policy decision(s) were recorded: <strong>{blocked}</strong> blocked and <strong>{allowed}</strong> allowed.</p>",
            records = snapshot.records.len(),
            decisions = rows.len(),
            blocked = total_blocked,
            allowed = total_allowed,
        );
    }
    html.push_str("<p>Every record in this dossier is an <strong>observed</strong> QAT record: QAT recorded the decision at the moment the call was made, signed it into the hash chain, and sealed the chain into the proof. Nothing below is inferred from external telemetry or reconstructed after the fact.</p>");
    html.push_str("<p class=\"note\"><strong>Boundary of the claim.</strong> QAT mediates the stdio JSON-RPC path with a T0 policy gate. This is <strong>not syscall-level interception</strong>, not a kernel sandbox, and not a guarantee about what an allowed MCP server does with its own process. For wargame records, zero escapes is evidence about the finite seeded vector set shown, not a proof of zero escapes in the universe.</p>");
    html.push_str("</div></section>");

    // Chain of custody.
    html.push_str("<section><h2>Chain of custody</h2>");
    html.push_str("<p class=\"sub\">Values covered by the proof's Ed25519 signature and BLAKE3 bundle hash. Verify independently with <code>qat proof verify</code> or the WASM verifier.</p>");
    html.push_str("<dl class=\"kv\">");
    let _ = write!(
        html,
        "<dt>verification</dt><dd><span class=\"tag ok\">PASSED</span> Ed25519 signature · BLAKE3 chain · parents · metadata anchor</dd>"
    );
    let _ = write!(
        html,
        "<dt>proof format</dt><dd><code>{}</code></dd>",
        esc(&bundle.format)
    );
    let _ = write!(
        html,
        "<dt>ledger head</dt><dd><code class=\"hash\">{}</code></dd>",
        esc(&snapshot.head)
    );
    let _ = write!(
        html,
        "<dt>bundle hash</dt><dd><code class=\"hash\">{}</code></dd>",
        esc(&bundle.bundle_hash)
    );
    let _ = write!(
        html,
        "<dt>ledger public key</dt><dd><code class=\"hash\">{}</code></dd>",
        esc(&bundle.ledger_public_key)
    );
    let _ = write!(
        html,
        "<dt>bundle signature</dt><dd><code class=\"hash\">{}</code></dd>",
        esc(&bundle.signature)
    );
    let _ = write!(
        html,
        "<dt>issued at</dt><dd><code>{}</code> <span class=\"muted\">({} µs)</span></dd>",
        esc(&issued),
        bundle.issued_at_us
    );
    let _ = write!(
        html,
        "<dt>snapshot as of</dt><dd><code>{}</code> <span class=\"muted\">({} µs)</span></dd>",
        esc(&as_of),
        snapshot.as_of_us
    );
    let _ = write!(
        html,
        "<dt>records</dt><dd>{} total · {} node(s) · {} edge(s)</dd>",
        snapshot.records.len(),
        snapshot.nodes.len(),
        snapshot.edges.len()
    );
    html.push_str("</dl></section>");

    // Blocked actions.
    html.push_str("<section><h2>Blocked actions</h2>");
    let _ = write!(
        html,
        "<p class=\"sub\">{} call(s) were denied or required review and were <strong>not forwarded</strong> to the MCP server. Each row is a signed ledger record.</p>",
        blocked_rows.len()
    );
    if blocked_rows.is_empty() {
        html.push_str("<p class=\"muted\">No blocked actions are present in this proof.</p>");
    } else {
        html.push_str(&decision_table(&blocked_rows, wargame.is_some()));
    }
    html.push_str("</section>");

    // Allowed actions.
    html.push_str("<section><h2>Allowed actions</h2>");
    let _ = write!(
        html,
        "<p class=\"sub\">{} call(s) passed the policy gate and were forwarded. Allowed calls are still recorded as observed evidence before forwarding.</p>",
        allowed_rows.len()
    );
    if allowed_rows.is_empty() {
        html.push_str("<p class=\"muted\">No allowed actions are present in this proof.</p>");
    } else {
        html.push_str(&decision_table(&allowed_rows, wargame.is_some()));
    }
    html.push_str("</section>");

    // Wargame coverage.
    if let Some(wargame) = &wargame {
        html.push_str("<section><h2>Wargame coverage</h2>");
        let _ = write!(
            html,
            "<p class=\"sub\">Seeded deterministic attack run. Vector digest <code class=\"hash\">{}</code> · seed <code>{}</code>. The digest commits to the exact generated vector list; the same seed and iteration count reproduce it.</p>",
            esc(&wargame.vector_digest),
            esc(&wargame.seed)
        );
        html.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Family</th><th>Blocked</th><th>Total</th><th>Outcome</th></tr></thead><tbody>");
        for (family, blocked, total) in &wargame.family_rows {
            let ok = blocked == total;
            let _ = write!(
                html,
                "<tr><td><code>{}</code></td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td><span class=\"tag {}\">{}</span></td></tr>",
                esc(family),
                blocked,
                total,
                if ok { "ok" } else { "danger" },
                if ok { "all blocked" } else { "ESCAPE" }
            );
        }
        html.push_str("</tbody></table></div>");
        let _ = write!(
            html,
            "<p class=\"sub\" style=\"margin-top:14px\">Scope-layer blocks: <strong>{}</strong> · controls: <strong>{}/{}</strong> allowed · summary record <code>{}</code>.</p>",
            wargame.scope_layer_blocks,
            wargame.controls_passed,
            wargame.controls_total,
            esc(&short_hash(&wargame.summary_hash))
        );
        if !wargame.honesty.is_empty() {
            let _ = write!(
                html,
                "<div class=\"note\"><strong>Honest scope.</strong> {}</div>",
                esc(&wargame.honesty)
            );
        }
        html.push_str("</section>");
    }

    // Ledger replay.
    html.push_str("<section><h2>Signed ledger replay</h2>");
    html.push_str("<p class=\"sub\">Every record in the sealed snapshot in chain order. Record ids are BLAKE3 digests of the canonical signed preimage; each record commits to its predecessor through <code>prev_hash</code>.</p>");
    html.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Seq</th><th>UTC time</th><th>Kind</th><th>Evidence</th><th>Label</th><th>Record id</th></tr></thead><tbody>");
    for node in &nodes {
        let _ = write!(
            html,
            "<tr><td class=\"mono\">{seq}</td><td class=\"mono nowrap\">{time}</td><td><span class=\"tag\">{kind}</span></td><td>{evidence}</td><td>{label}</td><td class=\"mono hash\" title=\"{id}\">{short}</td></tr>",
            seq = node.sequence,
            time = esc(&fmt_us(node.created_at_us)),
            kind = esc(node.kind.as_str()),
            evidence = esc(node.evidence.as_str()),
            label = esc(&node.label),
            id = esc(&node.id),
            short = esc(&short_hash(&node.id)),
        );
    }
    html.push_str("</tbody></table></div></section>");

    // Per-decision evidence.
    html.push_str("<section><h2>Decision evidence</h2>");
    html.push_str("<p class=\"sub\">Expand any row for the bound decision hash, policy reasons, argument digests and evidence references. Raw tool arguments are not stored — only their canonical BLAKE3/SHA-256 digests.</p>");
    if rows.is_empty() {
        html.push_str("<p class=\"muted\">No policy decisions are present in this proof.</p>");
    } else {
        html.push_str(&evidence_details(&rows.iter().collect::<Vec<_>>()));
    }
    html.push_str("</section>");

    // Control mapping, generated from the embedded mapping file.
    match crate::controls::dossier_section(bundle) {
        Ok(section) => html.push_str(&section),
        Err(error) => {
            let _ = write!(
                html,
                "<section><h2>Control mapping</h2><p class=\"note\">The control mapping could not be rendered: {}</p></section>",
                esc(&error.to_string())
            );
        }
    }

    // Verify + limits.
    html.push_str("<section><h2>Verify this dossier</h2>");
    html.push_str("<div class=\"rules\"><div class=\"card\"><h4>Offline verification</h4>");
    let _ = write!(
        html,
        "<p>Run the shipped verifier against the exact proof file this dossier was rendered from, pinning the ledger key this dossier was checked against:</p><pre>qat proof verify {} --public-key {}</pre>",
        esc(proof_label),
        esc(&bundle.ledger_public_key)
    );
    html.push_str("<p>Or use the browser/WASM verifier for the same bundle. Verification recomputes every record hash, the <code>prev_hash</code> chain, Ed25519 signatures, parent links and the metadata anchor; it makes no network calls.</p></div>");
    html.push_str("<div class=\"card\"><h4>What this does not prove</h4>");
    html.push_str("<p>It does not prove the MCP server was sandboxed, that syscalls were intercepted, or that every possible argument encoding is safe. QAT intercepts <code>tools/call</code> on the stdio JSON-RPC path and applies a T0 default-deny policy gate plus a workspace path guard.</p>");
    html.push_str("<p>It does not prove that an allowed tool behaved benignly after it was forwarded. Observed records show what QAT decided and recorded, not the server's internal effects.</p>");
    html.push_str("<p>For wargame proofs: the result covers the exact seeded vector set committed by the vector digest — a finite, reproducible test, not a universal security proof.</p></div></div></section>");

    html.push_str("<footer><span>Rendered deterministically from the sealed proof by <code>qat dossier</code> · no network · no external assets · no scripts</span>");
    let _ = write!(
        html,
        "<span>records {} · decisions {} · blocked {}</span></footer>",
        snapshot.records.len(),
        rows.len(),
        total_blocked
    );
    html.push_str("</main></body></html>\n");
    html
}

/// Run `qat dossier --proof <PATH> --out <FILE>`.
pub fn run_dossier(args: &DossierArgs) -> Result<()> {
    let raw = std::fs::read_to_string(&args.proof)
        .with_context(|| format!("reading proof {}", args.proof.display()))?;
    let pinned = args.public_key.trim().to_ascii_lowercase();
    if pinned.is_empty() {
        return Err(anyhow!(
            "qat dossier requires --public-key <64-hex>: an unpinned proof is not a full verification"
        ));
    }
    let bundle = SijillBundle::verify_json(&raw).map_err(|error| {
        anyhow!(
            "proof {} failed offline verification: {error}",
            args.proof.display()
        )
    })?;
    bundle.verify_with_public_key(&pinned).map_err(|error| {
        anyhow!(
            "proof {} failed offline verification: {error}",
            args.proof.display()
        )
    })?;
    if bundle.snapshot.head.is_empty() && bundle.snapshot.records.is_empty() {
        // An empty proof is valid but a dossier would say nothing; allow it, it
        // still documents the verified empty snapshot.
    }
    let proof_label = args.proof.display().to_string();
    let html = render_dossier(&bundle, &proof_label);
    if let Some(parent) = args.out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating dossier directory {}", parent.display()))?;
        }
    }
    std::fs::write(&args.out, html.as_bytes())
        .with_context(|| format!("writing dossier {}", args.out.display()))?;
    let decisions = bundle
        .snapshot
        .nodes
        .values()
        .filter(|node| decision_row(node).is_some())
        .count();
    println!(
        "dossier: {} ({} bytes, {} records, {} decisions, pinned verification PASSED)",
        args.out.display(),
        html.len(),
        bundle.record_count(),
        decisions
    );
    if decisions == 0 && bundle.record_count() == 0 {
        eprintln!("qat dossier: note — this proof seals an empty ledger");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escaping_covers_markup_characters() {
        assert_eq!(
            esc("<script>alert(\"x\") & 'y'</script>"),
            "&lt;script&gt;alert(&quot;x&quot;) &amp; &#39;y&#39;&lt;/script&gt;"
        );
    }

    #[test]
    fn short_hash_truncates_long_values_only() {
        assert_eq!(short_hash("0123456789abcdef0123"), "0123456789abcd…");
        assert_eq!(short_hash("abc"), "abc");
    }

    #[test]
    fn timestamps_render_as_rfc3339_utc() {
        assert_eq!(fmt_us(0), "1970-01-01T00:00:00.000Z");
        assert!(fmt_us(1_767_225_600_000_000).starts_with("2026-01-01T00:00:00.000Z"));
    }
}
