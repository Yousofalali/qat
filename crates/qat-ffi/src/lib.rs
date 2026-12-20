//! Shared Flutter-facing service layer.
//!
//! The generated cdylib (`qat_core.dll`) wraps these functions through
//! `flutter_rust_bridge`. Every function returns JSON with an `ok` flag so a
//! malformed command or a denied capability is a value, never a panic.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use chrono::{TimeZone, Utc};
use qat_core_lib::ledger::{EvidenceClass, LedgerError, NodeDraft, NodeKind};
use qat_core_lib::scope::{parse_ttl, MintRequest};
use qat_core_lib::QatRuntime;
use qat_cybernetics::QatEngine;
use qat_hud::KillSwitchHandle;
use qat_rsi::{RsiEngine, SynthesisRequest, ToolOperation};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct AppState {
    runtime: Arc<QatRuntime>,
    engine: QatEngine,
    events: Mutex<Vec<Value>>,
    workbench: Mutex<Option<Value>>,
    rsi: Mutex<Value>,
    rsi_engine: Mutex<Option<Arc<RsiEngine>>>,
    kill_switch: Mutex<Option<KillSwitchHandle>>,
}

static STATE: OnceLock<Mutex<Option<Arc<AppState>>>> = OnceLock::new();

fn now_us() -> i64 {
    Utc::now().timestamp_micros()
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn error_json(message: impl AsRef<str>) -> String {
    json!({"ok": false, "error": message.as_ref(), "generated_utc": now_iso()}).to_string()
}

fn iso_from_us(us: i64) -> String {
    Utc.timestamp_micros(us)
        .single()
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_else(|| format!("{us}us"))
}

/// Liveness text that proves the Rust library was loaded by the Flutter shell.
pub fn ffi_ping() -> String {
    format!("QAT {VERSION} core online · pid {}", std::process::id())
}

fn state_slot() -> &'static Mutex<Option<Arc<AppState>>> {
    STATE.get_or_init(|| Mutex::new(None))
}

fn current_state() -> Option<Arc<AppState>> {
    state_slot().lock().ok().and_then(|guard| guard.clone())
}

fn home_dir() -> PathBuf {
    qat_core_lib::data_dir()
}

fn seed_genesis(runtime: &QatRuntime) -> Result<(), LedgerError> {
    if !runtime.ledger.is_empty()? {
        return Ok(());
    }
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unidentified-host".to_string());
    let mut attributes = BTreeMap::new();
    attributes.insert("hostname".to_string(), json!(host));
    attributes.insert("os".to_string(), json!(std::env::consts::OS));
    attributes.insert("arch".to_string(), json!(std::env::consts::ARCH));
    attributes.insert("source".to_string(), json!("qat local self-attestation"));
    runtime.ledger.append_node(NodeDraft {
        kind: NodeKind::Host,
        label: format!("Sovereign host · {host}"),
        attributes,
        evidence: EvidenceClass::Observed,
        parents: Vec::new(),
        created_at_us: None,
    })?;
    Ok(())
}

fn open_state(home: Option<String>) -> Result<Arc<AppState>, String> {
    let configured = home
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(home_dir);
    let runtime = Arc::new(QatRuntime::open(&configured).map_err(|error| error.to_string())?);
    seed_genesis(&runtime).map_err(|error| error.to_string())?;
    let engine = QatEngine::new(Arc::clone(&runtime)).map_err(|error| error.to_string())?;
    let state = Arc::new(AppState {
        runtime,
        engine,
        events: Mutex::new(Vec::new()),
        workbench: Mutex::new(None),
        rsi: Mutex::new(json!({"tools": [], "skills": [], "last": null})),
        rsi_engine: Mutex::new(None),
        kill_switch: Mutex::new(None),
    });
    state.push_event(
        "hud.runtime.started",
        json!({"home": configured.display().to_string(), "version": VERSION}),
    );
    *state_slot().lock().map_err(|error| error.to_string())? = Some(state.clone());
    Ok(state)
}

fn ensure_state() -> Result<Arc<AppState>, String> {
    if let Some(state) = current_state() {
        return Ok(state);
    }
    open_state(None)
}

impl AppState {
    fn push_event(&self, topic: &str, payload: Value) {
        let event = json!({
            "topic": topic,
            "timestamp_us": now_us(),
            "timestamp_utc": now_iso(),
            "payload": payload,
        });
        if let Ok(mut events) = self.events.lock() {
            events.push(event);
            if events.len() > 256 {
                let overflow = events.len() - 256;
                events.drain(0..overflow);
            }
        }
        let _ = self.runtime.record_event(topic, &payload);
    }

    fn event_list(&self) -> Vec<Value> {
        self.events
            .lock()
            .map(|events| events.clone())
            .unwrap_or_default()
    }

    fn kill_state(&self) -> (bool, u64, bool) {
        let guard = self
            .kill_switch
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match guard.as_ref() {
            Some(handle) => (true, handle.generation(), handle.triggered()),
            None => (false, 0, false),
        }
    }

    fn kill_triggered(&self) -> bool {
        self.kill_state().2
    }
}

fn node_view(node: &qat_core_lib::ledger::LedgerNode) -> Value {
    json!({
        "id": node.id,
        "short": &node.id[..node.id.len().min(12)],
        "label": node.label,
        "kind": node.kind,
        "evidence": node.evidence,
        "sequence": node.sequence,
        "created_at_us": node.created_at_us,
        "created_utc": iso_from_us(node.created_at_us),
        "sha256": node.sha256,
        "blake3": node.blake3,
        "parents": node.parents,
        "attributes": node.attributes,
    })
}

fn edge_view(edge: &qat_core_lib::ledger::LedgerEdge) -> Value {
    json!({
        "id": edge.id,
        "short": &edge.id[..edge.id.len().min(12)],
        "from": edge.from,
        "to": edge.to,
        "relation": edge.relation,
        "evidence": edge.evidence,
        "sequence": edge.sequence,
        "created_at_us": edge.created_at_us,
        "sha256": edge.sha256,
    })
}

fn topology(snapshot: &qat_core_lib::ledger::Snapshot) -> Value {
    let nodes: Vec<Value> = snapshot.nodes.values().map(node_view).collect();
    let edges: Vec<Value> = snapshot.edges.values().map(edge_view).collect();
    json!({"nodes": nodes, "edges": edges})
}

fn timeline(snapshot: &qat_core_lib::ledger::Snapshot) -> Vec<Value> {
    let mut rows: Vec<(u64, Value)> = snapshot
        .nodes
        .values()
        .map(|node| {
            (
                node.sequence,
                json!({
                    "sequence": node.sequence,
                    "record": "node",
                    "id": node.id,
                    "short": &node.id[..node.id.len().min(12)],
                    "kind": node.kind,
                    "label": node.label,
                    "evidence": node.evidence,
                    "created_at_us": node.created_at_us,
                    "created_utc": iso_from_us(node.created_at_us),
                    "sha256": node.sha256,
                }),
            )
        })
        .chain(snapshot.edges.values().map(|edge| {
            (
                edge.sequence,
                json!({
                    "sequence": edge.sequence,
                    "record": "edge",
                    "id": edge.id,
                    "short": &edge.id[..edge.id.len().min(12)],
                    "kind": "Edge",
                    "label": format!("{} → {} [{}]", &edge.from[..edge.from.len().min(8)], &edge.to[..edge.to.len().min(8)], edge.relation),
                    "evidence": edge.evidence,
                    "created_at_us": edge.created_at_us,
                    "created_utc": iso_from_us(edge.created_at_us),
                    "sha256": edge.sha256,
                }),
            )
        }))
        .collect();
    rows.sort_by_key(|(sequence, _)| *sequence);
    rows.into_iter().map(|(_, row)| row).collect()
}

fn token_views(state: &AppState) -> Value {
    let now = now_us();
    let tokens = state.runtime.scope.tokens().unwrap_or_default();
    let views: Vec<Value> = tokens
        .into_iter()
        .map(|token| {
            json!({
                "id": token.id,
                "subject": token.subject,
                "issuer": token.issuer_public_key,
                "not_before_us": token.not_before_us,
                "expires_at_us": token.expires_at_us,
                "expires_utc": iso_from_us(token.expires_at_us),
                "active": token.not_before_us <= now && now < token.expires_at_us,
                "operations": token.grants.operations,
                "cidrs": token.grants.cidrs,
                "domains": token.grants.domains,
                "processes": token.grants.processes,
                "binary_sha256": token.grants.binary_sha256,
                "signature_short": &token.signature[..token.signature.len().min(16)],
            })
        })
        .collect();
    json!({"issuer": state.runtime.scope.public_key_hex(), "tokens": views})
}

fn route_view(state: &AppState) -> Value {
    let decision = state.runtime.router.route();
    let mode = if decision.is_cloud() {
        "cloud"
    } else {
        "local"
    };
    let mut value = serde_json::to_value(&decision).unwrap_or_else(|_| json!({}));
    if let Some(map) = value.as_object_mut() {
        map.insert("mode".to_string(), json!(mode));
    }
    value
}

fn doctor_view(state: &AppState) -> Value {
    let backend = state.runtime.router.backend_report();
    let verify = state.runtime.ledger.verify();
    json!({
        "version": VERSION,
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "data_dir": state.runtime.data_dir.display().to_string(),
        "ledger_ok": matches!(&verify, Ok(report) if report.valid),
        "ledger_issues": verify.as_ref().map(|report| report.issues.clone()).unwrap_or_default(),
        "local_backend": backend,
        "wsl2": "unverified: Windows Subsystem for Linux is not installed on this host",
        "runtime": "wasm32-wasip2 target installed; toolchain probe in qat doctor",
    })
}

fn attr_text(attributes: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    attributes.get(key).and_then(|value| match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    })
}

fn trap_views(snapshot: &qat_core_lib::ledger::Snapshot) -> Vec<Value> {
    let mut nodes: Vec<_> = snapshot
        .nodes
        .values()
        .filter(|node| node.kind == NodeKind::DecoyNode)
        .collect();
    nodes.sort_by_key(|node| std::cmp::Reverse(node.sequence));
    nodes
        .into_iter()
        .take(64)
        .map(|node| {
            let attrs = &node.attributes;
            let source = attr_text(attrs, "source").unwrap_or_else(|| "unknown".to_string());
            let qname = attr_text(attrs, "qname");
            let path = attr_text(attrs, "path")
                .or_else(|| qname.clone())
                .unwrap_or_else(|| node.label.clone());
            let method = attr_text(attrs, "method")
                .or_else(|| qname.as_ref().map(|_| "DNS".to_string()))
                .unwrap_or_else(|| "TRAP".to_string());
            let timestamp_us = attr_text(attrs, "ts")
                .and_then(|text| text.parse::<i64>().ok())
                .unwrap_or(node.created_at_us);
            let severity = attr_text(attrs, "severity")
                .or_else(|| attr_text(attrs, "verdict"))
                .unwrap_or_else(|| "info".to_string());
            let verdict = attr_text(attrs, "verdict").unwrap_or_else(|| "trap".to_string());
            let token = attr_text(attrs, "token");
            json!({
                "id": node.id,
                "label": node.label,
                "source": source,
                "path": path,
                "method": method,
                "query": attr_text(attrs, "query"),
                "timestamp_us": timestamp_us,
                "timestamp_utc": iso_from_us(timestamp_us),
                "severity": severity,
                "verdict": verdict,
                "token": token,
                "qname": qname,
                "node_sha256": node.sha256,
            })
        })
        .collect()
}

fn hex_preview(path: &Path, max_bytes: usize) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("reading binary: {error}"))?;
    let take = bytes.len().min(max_bytes);
    let mut output = String::new();
    for (line, chunk) in bytes[..take].chunks(16).enumerate() {
        let offset = line * 16;
        output.push_str(&format!("{offset:08x}  "));
        for index in 0..16 {
            if let Some(byte) = chunk.get(index) {
                output.push_str(&format!("{byte:02x} "));
            } else {
                output.push_str("   ");
            }
            if index == 7 {
                output.push(' ');
            }
        }
        output.push(' ');
        output.push('|');
        for byte in chunk {
            let ch = if (0x20..=0x7e).contains(byte) {
                *byte as char
            } else {
                '.'
            };
            output.push(ch);
        }
        output.push_str("|\n");
    }
    if bytes.len() > take {
        output.push_str(&format!("… {} more byte(s)\n", bytes.len() - take));
    }
    Ok(output)
}

fn workbench_view(report: &qat_re::ReReport) -> Result<Value, String> {
    let binary = &report.binary;
    let decomp = &report.decompilation;
    let kind = serde_json::to_value(&binary.kind).unwrap_or_else(|_| json!("unknown"));
    let hex = hex_preview(Path::new(&binary.path), 256)?;
    let cfg_blocks: Vec<Value> = decomp
        .cfg
        .blocks
        .iter()
        .map(|block| {
            json!({
                "id": block.id.to_string(),
                "label": block.label,
                "address": block.address,
                "text": block.text,
                "successors": block.successors,
            })
        })
        .collect();
    let call_nodes: Vec<Value> = decomp
        .call_graph
        .nodes
        .iter()
        .map(|name| json!({"id": name, "label": name}))
        .collect();
    let call_edges: Vec<Value> = decomp
        .call_graph
        .edges
        .iter()
        .map(|edge| {
            json!({
                "caller": edge.caller,
                "callee": edge.callee,
                "inferred": edge.inferred,
            })
        })
        .collect();
    Ok(json!({
        "path": binary.path,
        "name": binary.file_name,
        "sha256": binary.sha256,
        "kind": kind,
        "architecture": binary.architecture,
        "format": binary.format,
        "size": binary.size,
        "entry": binary.entry,
        "function": decomp.function,
        "function_address": decomp.address,
        "hex_preview": hex,
        "pseudocode": decomp.pseudocode,
        "artifact_id": decomp.artifact_id,
        "binary_id": decomp.binary_id,
        "analysis_status": decomp.status,
        "line_count": decomp.line_count,
        "confidence": decomp.confidence,
        "partial": decomp.partial,
        "evidence": decomp.evidence,
        "cfg_blocks": cfg_blocks,
        "call_graph": {"nodes": call_nodes, "edges": call_edges},
        "fuzz": {
            "status": "not_run",
            "iterations": 0,
            "crashes": 0,
            "unique_crashes": 0,
            "seed": 0,
            "dictionary": [],
            "last_signature": "",
        },
        "patch": null,
        "ledger": report.ledger,
        "event": report.event,
        "observed_utc": report.observed_utc,
    }))
}

fn analyze_path(state: &AppState, path: &str) -> Result<Value, String> {
    let report = state
        .engine
        .re()
        .analyze(Path::new(path), None)
        .map_err(|error| error.to_string())?;
    let workbench = workbench_view(&report)?;
    *state
        .workbench
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(workbench.clone());
    let output = format!(
        "zword analysis complete\npath: {}\nsha256: {}\nstatus: {} · {} line(s) · {} CFG block(s)\nartifact: {}",
        report.binary.path,
        report.binary.sha256,
        report.decompilation.status,
        report.decompilation.line_count,
        workbench["cfg_blocks"].as_array().map(Vec::len).unwrap_or(0),
        report.decompilation.artifact_id.as_deref().unwrap_or("-")
    );
    Ok(json!({"ok": true, "output": output, "workbench": workbench}))
}

fn rsi_engine(state: &AppState) -> Result<Arc<RsiEngine>, String> {
    let mut guard = state
        .rsi_engine
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(engine) = guard.as_ref() {
        return Ok(Arc::clone(engine));
    }
    let engine =
        Arc::new(RsiEngine::new(Arc::clone(&state.runtime)).map_err(|error| error.to_string())?);
    *guard = Some(Arc::clone(&engine));
    Ok(engine)
}

fn rsi_synthesize(state: &AppState) -> Result<Value, String> {
    let engine = rsi_engine(state)?;
    let request = SynthesisRequest::new(
        "hex-decode",
        "Decode hexadecimal bytes into UTF-8 text for the QAT tactical command deck",
        ToolOperation::HexDecode,
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("starting synthesis runtime: {error}"))?;
    let report = runtime
        .block_on(engine.synthesize_and_mount(&request))
        .map_err(|error| error.to_string())?;
    let invocation = engine
        .invoke("hex-decode", "68656c6c6f")
        .unwrap_or_default();
    let skill = engine
        .distill_episode_from_mount("hex-decode", &format!("hud-episode-{}", now_us()), None)
        .ok();
    let tools: Vec<Value> = engine
        .tools()
        .into_iter()
        .map(|descriptor| {
            json!({
                "name": descriptor.name,
                "version": descriptor.version,
                "sha256": descriptor.wasm_sha256,
                "status": "mounted",
                "tests_passed": descriptor.tests_passed,
                "tests_total": descriptor.tests_total,
                "mounted": true,
                "description": "Built-in HUD request: compile, sandbox-test and hot-mount the hex-decode tool",
                "builtin_request": "hex-decode",
                "generation": descriptor.generation,
            })
        })
        .collect();
    let mut skills: Vec<Value> = Vec::new();
    if let Some(bundle) = &skill {
        let verified = bundle
            .verify()
            .map(|verification| verification.valid)
            .unwrap_or(false);
        skills.push(json!({
            "name": bundle.manifest.skill_name,
            "path": bundle.dir.display().to_string(),
            "signed": verified,
            "description": bundle.manifest.description,
            "sha256": bundle.manifest.tool.wasm_sha256,
            "issuer": bundle.manifest.issuer_public_key,
            "skill_md": bundle.skill_md_path().display().to_string(),
        }));
    }
    let last = json!({
        "name": report.synthesis.tool_name,
        "version": report.synthesis.version,
        "source_sha256": report.mount.descriptor.source_sha256,
        "wasm_sha256": report.mount.descriptor.wasm_sha256,
        "tests": [{
            "name": "sandbox_cases",
            "ok": report.mount.sandbox.passed == report.mount.sandbox.cases,
            "detail": format!("{}/{} exact-match cases", report.mount.sandbox.passed, report.mount.sandbox.cases),
        }],
        "mounted": true,
        "hot_swapped": report.mount.replaced,
        "generation": report.mount.descriptor.generation,
        "timestamp_utc": now_iso(),
        "wasm_path": skill.as_ref().map(|bundle| bundle.tool_wasm_path().display().to_string()).unwrap_or_default(),
        "sandbox": report.mount.sandbox,
        "backend": format!("{:?}", report.synthesis.backend).to_ascii_lowercase(),
        "model": report.synthesis.model,
        "fallback_reason": report.synthesis.fallback_reason,
        "output": invocation,
    });
    let view = json!({"tools": tools, "skills": skills, "last": last});
    *state
        .rsi
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = view.clone();
    let output = format!(
        "Wasm tool hot-mounted: {} v{} · {}/{} sandbox cases · invoke(68656c6c6f)=\"{}\" · hot_swapped={} · skill signed={}",
        report.synthesis.tool_name,
        report.synthesis.version,
        report.mount.sandbox.passed,
        report.mount.sandbox.cases,
        invocation,
        report.mount.replaced,
        skills.first().and_then(|skill| skill["signed"].as_bool()).unwrap_or(false)
    );
    Ok(json!({"ok": true, "output": output, "rsi": view}))
}

fn build_snapshot(state: &AppState) -> Value {
    let snapshot = match state.runtime.ledger.checkout("") {
        Ok(snapshot) => snapshot,
        Err(error) => return json!({"ok": false, "error": error.to_string()}),
    };
    let verify = state.runtime.ledger.verify();
    let valid = matches!(&verify, Ok(report) if report.valid);
    let observed = snapshot
        .nodes
        .values()
        .filter(|node| node.evidence == EvidenceClass::Observed)
        .count()
        + snapshot
            .edges
            .values()
            .filter(|edge| edge.evidence == EvidenceClass::Observed)
            .count();
    let inferred = snapshot.nodes.len() + snapshot.edges.len() - observed;
    let tokens = token_views(state);
    let active_tokens = tokens["tokens"]
        .as_array()
        .map(|list| list.iter().filter(|token| token["active"] == true).count())
        .unwrap_or(0);
    let (armed, generation, triggered) = state.kill_state();
    let workbench = state.workbench.lock().ok().and_then(|value| value.clone());
    let rsi = state
        .rsi
        .lock()
        .map(|value| value.clone())
        .unwrap_or_else(|_| json!({}));
    let traps = trap_views(&snapshot);
    let route = route_view(state);
    let mode = route["mode"].as_str().unwrap_or("local").to_string();
    json!({
        "ok": true,
        "version": VERSION,
        "generated_utc": now_iso(),
        "generated_at_us": now_us(),
        "route": route,
        "route_mode": mode,
        "stats": {
            "records": snapshot.records.len(),
            "nodes": snapshot.nodes.len(),
            "edges": snapshot.edges.len(),
            "observed": observed,
            "inferred": inferred,
            "scope_tokens": tokens["tokens"].as_array().map(Vec::len).unwrap_or(0),
            "active_tokens": active_tokens,
            "bus_sequence": state.runtime.bus.next_sequence(),
        },
        "scope": tokens,
        "topology": topology(&snapshot),
        "timeline": timeline(&snapshot),
        "evidence": {
            "head": snapshot.head,
            "verified": valid,
            "records": snapshot.records.len(),
            "observed": observed,
            "inferred": inferred,
            "ledger_key": state.runtime.ledger.public_key_hex(),
            "issues": verify.as_ref().map(|report| report.issues.clone()).unwrap_or_default(),
        },
        "events": state.event_list(),
        "rsi": rsi,
        "workbench": workbench,
        "traps": traps,
        "mesh": {
            "peers": [],
            "local_bus_sequence": state.runtime.bus.next_sequence(),
            "discovery": "none",
            "hud_joined": false,
            "note": "The HUD does not discover or join mesh peers. `qat mesh serve` and `qat mesh join` perform one mTLS QUIC request; certificates name localhost."
        },
        "kill_switch": {"armed": armed, "generation": generation, "triggered": triggered},
        "doctor": doctor_view(state),
        "commands": [
            "status", "ledger verify", "scope list",
            "scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h",
            "replay <merkle-prefix|timestamp>", "proof export <target> --format md",
            "analyze <binary>", "rsi synthesize"
        ],
    })
}

/// Initialize (or re-initialize) the runtime home and return the dashboard snapshot.
pub fn qat_init(home: Option<String>) -> String {
    match open_state(home) {
        Ok(state) => build_snapshot(&state).to_string(),
        Err(error) => error_json(error),
    }
}

/// Return the complete HUD projection for the current runtime state.
pub fn qat_snapshot() -> String {
    match ensure_state() {
        Ok(state) => build_snapshot(&state).to_string(),
        Err(error) => error_json(error),
    }
}

/// Execute one command-bar request. The same grammar backs `qat` CLI subcommands.
pub fn qat_command(input: String) -> String {
    let state = match ensure_state() {
        Ok(state) => state,
        Err(error) => return error_json(error),
    };
    match run_command(&state, &input) {
        Ok((output, extra)) => {
            state.push_event("hud.command", json!({"input": input, "ok": true}));
            let mut value = json!({"ok": true, "input": input, "output": output});
            if let Some(extra) = extra {
                value["data"] = extra;
            }
            value.to_string()
        }
        Err(error) => {
            state.push_event(
                "hud.command",
                json!({"input": input, "ok": false, "error": error}),
            );
            json!({"ok": false, "input": input, "error": error, "output": error}).to_string()
        }
    }
}

fn split_command(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            } else {
                current.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn flag_values(args: &[String], name: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut index = 0;
    while index < args.len() {
        if args[index] == name {
            if let Some(value) = args.get(index + 1) {
                values.push(value.clone());
                index += 1;
            }
        }
        index += 1;
    }
    values
}

fn flag_one(args: &[String], name: &str) -> Option<String> {
    flag_values(args, name).into_iter().last()
}

fn run_command(state: &AppState, input: &str) -> Result<(String, Option<Value>), String> {
    let tokens = split_command(input);
    if tokens.is_empty() {
        return Ok(("Type `help` for the QAT command deck.".to_string(), None));
    }
    let first = tokens[0].to_ascii_lowercase();
    match first.as_str() {
        "help" | "?" => Ok((
            "QAT command deck\n  status                          runtime, route, ledger and scope summary\n  ledger verify                   verify BLAKE3/Ed25519 chain\n  scope list                      list capability tokens\n  scope mint --cidr <CIDR> --domain <DOMAIN> --ttl <1h> [--operation recon]\n  replay <hash-or-timestamp>      deterministic ledger checkout\n  proof export [target] [--format md|json]\n  analyze <binary>                zword typed-C decompilation + CFG\n  rsi synthesize                  compile, test and hot-mount a Wasm tool\n  ping                            liveness".to_string(),
            None,
        )),
        "ping" => Ok((ffi_ping(), None)),
        "status" => {
            let snapshot = build_snapshot(state);
            let summary = format!(
                "QAT {VERSION} · route {} · ledger {} records · {} nodes / {} edges · {} active scope token(s)\nhead {}",
                snapshot["route_mode"].as_str().unwrap_or("local"),
                snapshot["stats"]["records"],
                snapshot["stats"]["nodes"],
                snapshot["stats"]["edges"],
                snapshot["stats"]["active_tokens"],
                snapshot["evidence"]["head"].as_str().unwrap_or("(empty)")
            );
            Ok((summary, Some(snapshot)))
        }
        "ledger" => {
            let sub = tokens.get(1).map(String::as_str).unwrap_or("verify");
            if sub != "verify" {
                return Err(format!("unknown ledger subcommand `{sub}`; use `ledger verify`"));
            }
            let report = state.runtime.ledger.verify().map_err(|error| error.to_string())?;
            let output = format!(
                "ledger {} · {} record(s) · head {}{}",
                if report.valid { "VALID" } else { "INVALID" },
                report.records,
                if report.head.is_empty() { "(empty)" } else { &report.head },
                if report.issues.is_empty() { String::new() } else { format!("\nissues: {}", report.issues.join(" | ")) }
            );
            Ok((output, Some(serde_json::to_value(&report).unwrap_or(Value::Null))))
        }
        "scope" => match tokens.get(1).map(String::as_str) {
            Some("list") => {
                let tokens_value = token_views(state);
                let list = tokens_value["tokens"].as_array().cloned().unwrap_or_default();
                let mut lines = vec![format!("scope issuer {}", state.runtime.scope.public_key_hex())];
                if list.is_empty() {
                    lines.push("no capability tokens · default-deny active".to_string());
                }
                for token in &list {
                    lines.push(format!(
                        "{} · {} · {} · expires {}",
                        token["id"].as_str().unwrap_or("?"),
                        token["subject"].as_str().unwrap_or("-"),
                        if token["active"] == true { "ACTIVE" } else { "INACTIVE" },
                        token["expires_utc"].as_str().unwrap_or("-")
                    ));
                }
                Ok((lines.join("\n"), Some(tokens_value)))
            }
            Some("mint") => {
                let args = &tokens[2..];
                let ttl = flag_one(args, "--ttl").unwrap_or_else(|| "1h".to_string());
                let ttl_secs = parse_ttl(&ttl).map_err(|error| error.to_string())?;
                let subject = flag_one(args, "--subject").unwrap_or_else(|| "operator".to_string());
                let mut operations = flag_values(args, "--operation");
                if operations.is_empty() {
                    operations.push("*".to_string());
                }
                let request = MintRequest {
                    subject,
                    cidrs: flag_values(args, "--cidr"),
                    domains: flag_values(args, "--domain"),
                    processes: flag_values(args, "--process"),
                    binary_sha256: flag_values(args, "--sha256"),
                    operations,
                    ttl_secs,
                };
                let token = state.runtime.scope.mint(request).map_err(|error| error.to_string())?;
                let output = format!(
                    "minted capability {}\nsubject: {}\nexpires: {}\nfile: {}/scopes/{}.qat-scope",
                    token.id,
                    token.subject,
                    iso_from_us(token.expires_at_us),
                    state.runtime.data_dir.display(),
                    token.id
                );
                Ok((output, Some(serde_json::to_value(&token).unwrap_or(Value::Null))))
            }
            _ => Err("use `scope list` or `scope mint --cidr <CIDR> --domain <DOMAIN> --ttl <1h>`".to_string()),
        },
        "replay" | "checkout" => {
            let target = tokens.get(1).cloned().unwrap_or_default();
            let snapshot = state.runtime.ledger.checkout(&target).map_err(|error| error.to_string())?;
            let output = format!(
                "checkout {}\nhead: {}\nas_of: {}\nnodes: {} · edges: {} · records: {}",
                if target.is_empty() { "(head)" } else { &target },
                if snapshot.head.is_empty() { "(empty)" } else { &snapshot.head },
                iso_from_us(snapshot.as_of_us),
                snapshot.nodes.len(),
                snapshot.edges.len(),
                snapshot.records.len()
            );
            Ok((
                output,
                Some(json!({
                    "target": target,
                    "head": snapshot.head,
                    "as_of_us": snapshot.as_of_us,
                    "topology": topology(&snapshot),
                    "timeline": timeline(&snapshot),
                })),
            ))
        }
        "proof" => {
            if tokens.get(1).map(String::as_str) != Some("export") {
                return Err("use `proof export [target] [--format md|json]`".to_string());
            }
            let args = &tokens[2..];
            let mut target = String::new();
            let mut index = 0;
            while index < args.len() {
                if args[index] == "--format" || args[index] == "--target" {
                    index += 2;
                    continue;
                }
                if !args[index].starts_with("--") && target.is_empty() {
                    target = args[index].clone();
                }
                index += 1;
            }
            let format = flag_one(args, "--format").unwrap_or_else(|| "json".to_string());
            export_proof(state, &target, &format)
        }
        "analyze" => {
            let path = tokens.get(1).cloned().ok_or_else(|| "use `analyze <binary>`".to_string())?;
            if !std::path::Path::new(&path).exists() {
                return Err(format!("binary not found: {path}"));
            }
            if state.kill_triggered() {
                return Err("kill switch triggered — analysis halted; reset the kill switch first".to_string());
            }
            let value = analyze_path(state, &path)?;
            let output = value["output"].as_str().unwrap_or("analysis complete").to_string();
            Ok((output, Some(value["workbench"].clone())))
        }
        "rsi" => {
            if tokens.get(1).map(String::as_str) == Some("synthesize") {
                if state.kill_triggered() {
                    return Err("kill switch triggered — synthesis halted; reset the kill switch first".to_string());
                }
                let value = rsi_synthesize(state)?;
                let output = value["output"].as_str().unwrap_or("synthesis complete").to_string();
                Ok((output, Some(value["rsi"].clone())))
            } else {
                Err("use `rsi synthesize`".to_string())
            }
        }
        other => Err(format!("unknown command `{other}` · type `help`")),
    }
}

fn export_proof(
    state: &AppState,
    target: &str,
    format: &str,
) -> Result<(String, Option<Value>), String> {
    let extension = if format == "md" || format == "markdown" {
        "md"
    } else {
        "qat-proof"
    };
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let path = state
        .runtime
        .data_dir
        .join("proofs")
        .join(format!("sijill-{stamp}.{extension}"));
    let bundle = state
        .runtime
        .ledger
        .write_sijill(target, &path)
        .map_err(|error| error.to_string())?;
    let bytes = std::fs::read(&path).map_err(|error| error.to_string())?;
    let digest = hex::encode(Sha256::digest(&bytes));
    let output = format!(
        "sijill exported\npath: {}\nsha256: {}\nhead: {}",
        path.display(),
        digest,
        bundle.head()
    );
    Ok((
        output,
        Some(json!({
            "path": path.display().to_string(),
            "sha256": digest,
            "format": format,
            "head": bundle.head(),
            "records": bundle.record_count(),
            "verified": bundle
                .verify_with_public_key(&state.runtime.ledger.public_key_hex())
                .is_ok(),
        })),
    ))
}

/// Deterministic time-travel checkout projected for the HUD scrubber.
pub fn qat_checkout(target: String) -> String {
    let state = match ensure_state() {
        Ok(state) => state,
        Err(error) => return error_json(error),
    };
    match state.runtime.ledger.checkout(&target) {
        Ok(snapshot) => json!({
            "ok": true,
            "target": target,
            "head": snapshot.head,
            "as_of_us": snapshot.as_of_us,
            "topology": topology(&snapshot),
            "timeline": timeline(&snapshot),
            "records": snapshot.records.len(),
        })
        .to_string(),
        Err(error) => error_json(error.to_string()),
    }
}

/// Export a signed `.qat-proof` or Markdown Sijill and return its path + SHA-256.
pub fn qat_export_proof(target: String, format: String) -> String {
    let state = match ensure_state() {
        Ok(state) => state,
        Err(error) => return error_json(error),
    };
    match export_proof(&state, &target, &format) {
        Ok((output, data)) => {
            state.push_event("sijill.exported", data.clone().unwrap_or(Value::Null));
            json!({"ok": true, "output": output, "data": data}).to_string()
        }
        Err(error) => error_json(error),
    }
}

/// Engine hooks: these return an explicit error until the binary analyzer is
/// wired through qat-cybernetics.
pub fn qat_analyze(path: String) -> String {
    match ensure_state() {
        Ok(state) => {
            if state.kill_triggered() {
                return error_json(
                    "kill switch triggered — analysis halted; reset the kill switch first",
                );
            }
            match analyze_path(&state, &path) {
                Ok(value) => value.to_string(),
                Err(error) => error_json(error),
            }
        }
        Err(error) => error_json(error),
    }
}

/// Request a Wasm tool synthesis cycle and hot-mount.
pub fn qat_rsi_synthesize() -> String {
    match ensure_state() {
        Ok(state) => {
            if state.kill_triggered() {
                return error_json(
                    "kill switch triggered — synthesis halted; reset the kill switch first",
                );
            }
            match rsi_synthesize(&state) {
                Ok(value) => value.to_string(),
                Err(error) => error_json(error),
            }
        }
        Err(error) => error_json(error),
    }
}

/// Arm the hardware double-Esc kill switch for the HUD.
pub fn qat_arm_kill_switch() -> String {
    match ensure_state() {
        Ok(state) => {
            {
                let mut guard = state
                    .kill_switch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if guard.is_none() {
                    match KillSwitchHandle::install() {
                        Ok(handle) => *guard = Some(handle),
                        Err(error) => {
                            return error_json(format!("installing hardware kill switch: {error}"))
                        }
                    }
                }
            }
            let (armed, generation, triggered) = state.kill_state();
            let value = json!({
                "ok": true,
                "armed": armed,
                "generation": generation,
                "triggered": triggered,
                "output": "WH_KEYBOARD_LL hook armed · Esc ×2 within 900 ms gates HUD-initiated analysis and synthesis",
            });
            state.push_event("hud.killswitch.armed", value.clone());
            value.to_string()
        }
        Err(error) => error_json(error),
    }
}

/// Reset the kill-switch generation after the operator acknowledges the halt.
pub fn qat_reset_kill_switch() -> String {
    match ensure_state() {
        Ok(state) => {
            {
                let guard = state
                    .kill_switch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(handle) = guard.as_ref() {
                    handle.reset();
                }
            }
            let (armed, generation, triggered) = state.kill_state();
            let value = json!({
                "ok": true,
                "armed": armed,
                "generation": generation,
                "triggered": triggered,
                "output": if armed { "kill switch reset · hook remains armed" } else { "kill switch hook is not armed" },
            });
            state.push_event("hud.killswitch.reset", value.clone());
            value.to_string()
        }
        Err(error) => error_json(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::MutexGuard;

    /// `qat_init` replaces process-global `STATE`. Parallel tests would otherwise
    /// mint, snapshot, or export against whichever temporary home won the race.
    static FFI_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock_ffi_tests() -> MutexGuard<'static, ()> {
        FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn init_snapshot_and_command_roundtrip() {
        let _guard = lock_ffi_tests();
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::set_var("QAT_FORCE_LOCAL", "1");
        let snapshot: Value =
            serde_json::from_str(&qat_init(Some(dir.path().display().to_string())))
                .expect("snapshot JSON");
        assert_eq!(snapshot["ok"], true);
        assert_eq!(snapshot["stats"]["nodes"], 1);
        assert_eq!(snapshot["evidence"]["verified"], true);

        let denied = qat_command("scope list".to_string());
        let denied_value: Value = serde_json::from_str(&denied).expect("scope list JSON");
        assert_eq!(denied_value["ok"], true);
        assert!(denied_value["output"]
            .as_str()
            .unwrap_or("")
            .contains("default-deny"));

        let minted =
            qat_command("scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h".to_string());
        let minted_value: Value = serde_json::from_str(&minted).expect("mint JSON");
        assert_eq!(minted_value["ok"], true);
        assert_eq!(minted_value["data"]["grants"]["domains"][0], "localhost");

        let snapshot2: Value = serde_json::from_str(&qat_snapshot()).expect("snapshot2 JSON");
        assert_eq!(snapshot2["stats"]["active_tokens"], 1);
        assert_eq!(snapshot2["mesh"]["peers"], json!([]));
        assert_eq!(snapshot2["mesh"]["discovery"], "none");
        assert_eq!(snapshot2["mesh"]["hud_joined"], false);
        assert!(snapshot2["mesh"]["note"]
            .as_str()
            .unwrap_or("")
            .contains("does not discover"));

        let checkout = qat_checkout(String::new());
        let checkout_value: Value = serde_json::from_str(&checkout).expect("checkout JSON");
        assert_eq!(checkout_value["ok"], true);
        assert_eq!(checkout_value["records"], 1);

        let proof_dir = dir.path().to_path_buf();
        let proof = qat_export_proof(String::new(), "json".to_string());
        let proof_value: Value = serde_json::from_str(&proof).expect("proof JSON");
        assert_eq!(proof_value["ok"], true);
        let path = proof_value["data"]["path"].as_str().expect("proof path");
        assert!(std::path::Path::new(path).exists());
        assert!(path.starts_with(proof_dir.to_string_lossy().as_ref()));

        let armed: Value = serde_json::from_str(&qat_arm_kill_switch()).expect("kill switch JSON");
        if armed["ok"] == true {
            let output = armed["output"].as_str().unwrap_or("");
            assert!(
                output.contains("gates HUD-initiated analysis and synthesis"),
                "kill switch text must describe the actual gate, got {output}"
            );
            assert!(
                !output.contains("halts active engines"),
                "kill switch must not claim to halt engines it does not stop"
            );
        } else {
            assert!(
                armed["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains("requires Windows")
                    || armed["error"]
                        .as_str()
                        .unwrap_or("")
                        .contains("kill switch"),
                "non-Windows hosts must refuse to pretend the hook is armed: {armed}"
            );
        }
        std::env::remove_var("QAT_FORCE_LOCAL");
    }

    #[test]
    fn rsi_snapshot_reports_sandbox_case_counts_separately() {
        let _guard = lock_ffi_tests();
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::set_var("QAT_FORCE_LOCAL", "1");
        let snapshot: Value =
            serde_json::from_str(&qat_init(Some(dir.path().display().to_string())))
                .expect("snapshot JSON");
        assert_eq!(snapshot["ok"], true);
        assert_eq!(snapshot["rsi"]["tools"], json!([]));

        let synthesized: Value = serde_json::from_str(&qat_rsi_synthesize()).expect("rsi JSON");
        if synthesized["ok"] != true {
            // Hosts without the wasm32-wasip2 target cannot compile the tool;
            // the HUD must surface that failure rather than invent counts.
            assert!(synthesized["error"].as_str().unwrap_or("").len() > 0);
            std::env::remove_var("QAT_FORCE_LOCAL");
            return;
        }
        let tools = synthesized["rsi"]["tools"].as_array().expect("tools");
        assert!(!tools.is_empty());
        for tool in tools {
            let passed = tool["tests_passed"].as_u64().expect("tests_passed");
            let total = tool["tests_total"].as_u64().expect("tests_total");
            assert!(total >= passed);
            assert_eq!(tool["builtin_request"], "hex-decode");
        }
        let cases = synthesized["rsi"]["last"]["sandbox"]["cases"]
            .as_u64()
            .expect("sandbox cases");
        let passed = synthesized["rsi"]["last"]["sandbox"]["passed"]
            .as_u64()
            .expect("sandbox passed");
        assert_eq!(tools[0]["tests_total"].as_u64(), Some(cases));
        assert_eq!(tools[0]["tests_passed"].as_u64(), Some(passed));
        std::env::remove_var("QAT_FORCE_LOCAL");
    }
}
