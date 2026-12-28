//! QAT unified command-line surface.
//!
//! Running `qat` with no arguments launches the Flutter tactical HUD when a
//! release build is present. The `doctor`, `scope`, `replay` and `mesh`
//! subcommands work headlessly and are also the primitives used by QAT Bench.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use chrono::{SecondsFormat, Utc};
use clap::{Args, Parser, Subcommand};
use qat_brain::Decision;
use qat_core_lib::ledger::{EdgeDraft, EvidenceClass, NodeDraft, NodeKind};
use qat_core_lib::mesh::{MeshFrame, QuicMeshEndpoint};
use qat_core_lib::router::RouteDecision;
use qat_core_lib::scope::{parse_scope_target, parse_ttl, ActionRequest, MintRequest};
use qat_core_lib::QatRuntime;
use serde_json::{json, Value};

pub mod aegis;
pub mod aegis_hud;
pub mod anchor;
pub mod approval;
pub mod attestation;
pub mod capsule;
pub mod controls;
pub mod demo;
pub mod digest;
pub mod dossier;
pub mod escrow;
pub mod evidence;
pub mod exec;
pub mod flight;
pub mod provenance;
pub mod proxy;
pub mod proxy_http;
pub mod receipt;
pub mod redact;
pub mod wargame;
pub mod wrap;

pub use capsule::CapsuleCommands;
pub use controls::ControlsArgs;
pub use demo::DemoArgs;
pub use dossier::DossierArgs;
pub use escrow::EscrowCommands;
pub use proxy::ProxyArgs;
pub use proxy_http::ProxyHttpArgs;
pub use wargame::WargameArgs;
pub use wrap::WrapArgs;

/// Top-level CLI definition.
#[derive(Debug, Parser)]
#[command(
    name = "qat",
    version,
    about = "QAT (قَطّ) — the open Agent Flight Recorder",
    long_about = "QAT (قَطّ) is the open Agent Flight Recorder — bound the agent, record the evidence, prove what it did. Run `qat` with no arguments to launch the HUD, or use the headless commands below."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Headless commands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Inspect host capabilities, models, toolchain and runtime health.
    Doctor {
        /// Provision missing local dependencies that QAT can install safely.
        #[arg(long)]
        fix: bool,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Mint, list and revoke default-deny capability tokens.
    Scope {
        #[command(subcommand)]
        command: ScopeCommands,
    },
    /// Headless time-travel audit and signed Sijill proof export.
    Replay {
        /// Full or unique-prefix merkle hash, RFC 3339 timestamp, or empty for head.
        #[arg(default_value = "")]
        target: String,
        /// Write a signed `.qat-proof` or Markdown report to this path.
        #[arg(long)]
        proof: Option<PathBuf>,
        /// Print full deterministic snapshot JSON.
        #[arg(long)]
        json: bool,
    },
    /// One mTLS QUIC request/response. There is no peer discovery.
    Mesh {
        #[command(subcommand)]
        command: MeshCommands,
    },
    /// Append evidence-classed nodes and verify the signed ledger.
    Ledger {
        #[command(subcommand)]
        command: LedgerCommands,
    },
    /// Verify a signed Sijill `.qat-proof` offline.
    Proof {
        #[command(subcommand)]
        command: ProofCommands,
    },
    /// Deterministic offline T0 decision core: allow, deny or review one request.
    Brain {
        #[command(subcommand)]
        command: BrainCommands,
    },
    /// Run a stdio JSON-RPC 2.0 MCP firewall in front of a local MCP server command.
    ///
    /// The proxy spawns `<CMD...>` with piped stdio, relays newline-delimited
    /// JSON-RPC 2.0 in both directions, and intercepts `tools/call`: each call
    /// is mapped to a T0 (action, target) request and decided with
    /// `qat_brain::decide`. Only `allow` is forwarded; `deny` and `review` are
    /// answered with JSON-RPC error -32001 and never reach the server. Every
    /// decision is appended to the signed ledger as an observed record. This is
    /// a stdio policy gate, not syscall-level interception.
    ///
    /// Use `--auto-scope` for the built-in fail-closed workspace policy: read,
    /// list and recon only, file paths bound to `ws-<blake3>.workspace.qat`
    /// (workspace escapes become `escape-<blake3>.outside.qat` and are denied),
    /// and only localhost / loopback network targets. Without `--auto-scope`
    /// (or `--scope-grant FILE`) no scope is supplied, so every `tools/call`
    /// is default-denied while `initialize` and `tools/list` still pass.
    ///
    /// Exit status is the wrapped MCP server's exit status; diagnostics and the
    /// proof summary go to stderr so stdout carries only JSON-RPC lines.
    #[command(visible_alias = "mcp", after_help = proxy::PROXY_AFTER_HELP)]
    Proxy(ProxyArgs),
    /// Gate an MCP server reached over Streamable HTTP.
    ///
    /// The agent speaks newline-delimited JSON-RPC on stdio, the same as
    /// `qat proxy`. Each message is screened by the same gate. Allowed
    /// messages are POSTed to `--url`. A blocked `tools/call` is answered
    /// with JSON-RPC error -32001 and is not sent upstream. Decisions are
    /// signed ledger records, and `--proof-out` writes a proof at exit.
    ///
    /// This command does not listen as an HTTP server, does not speak the
    /// deprecated HTTP+SSE transport, and does not perform OAuth.
    ProxyHttp(ProxyHttpArgs),
    /// Find MCP client configs and put a QAT gate in front of local and
    /// remote MCP servers.
    ///
    /// `qat wrap` rewrites Claude Desktop, Claude Code, Cursor, VS Code,
    /// GitHub Copilot and Gemini CLI MCP configuration. A chosen stdio server
    /// is launched as `qat proxy --auto-scope --proof-out ... -- <original>`;
    /// a plain Streamable HTTP entry (`url`, and optionally `"type": "http"`)
    /// is rewritten to a stdio command `qat proxy-http --url <url> ...`.
    /// The original bytes are saved beside each file and recorded in a
    /// manifest under the QAT home. `qat wrap --undo` restores those bytes.
    /// `qat wrap --list` only reports what would be rewritten.
    ///
    /// SSE and WebSocket entries, and HTTP entries with headers, OAuth or
    /// extra settings, are listed and left unchanged.
    /// This command edits client configuration. It is not a sandbox.
    Wrap(WrapArgs),
    /// Run a deterministic offline Flight Recorder scenario and print a Receipt.
    ///
    /// `qat demo --catch-escape` feeds a fixed set of MCP `tools/call` requests
    /// through the same policy path as `qat proxy --auto-scope`, records every
    /// decision in a signed ledger under a temporary QAT home, exports and
    /// offline-verifies a `.qat-proof`, and prints a high-contrast Unicode
    /// Flight Recorder Receipt with counts, median decision latency, BLAKE3
    /// root and head, and a sealed line. No network is used.
    Demo(DemoArgs),
    /// Deterministic red-vs-blue fuzzer for the proxy policy; fails on any escape, seals a proof.
    ///
    /// Runs `--iterations` seeded attack vectors (path traversal, URL-encoded
    /// and Unicode homoglyph domains, CIDR edges, JSON-RPC argument smuggling)
    /// through the same screen as `qat proxy` plus a signed qat-scope token,
    /// with benign controls that must still pass. Every vector is appended to
    /// the signed ledger, and a signed proof is written to
    /// `dist/wargame-v1.2.0.qat-proof` by default and verified offline. Exits
    /// non-zero if any attack escapes or any control is wrongly blocked.
    Wargame(WargameArgs),
    /// Internal stdio MCP child used by `qat wargame --child`.
    #[command(hide = true)]
    WargameChild(wargame::WargameChildArgs),
    /// Render a signed `.qat-proof` as a self-contained HTML incident dossier.
    ///
    /// The dossier is rendered only from a proof that passes offline Ed25519 +
    /// BLAKE3 verification. It contains inline CSS, no scripts and no external
    /// assets (strict CSP), and is byte-deterministic for the same proof:
    /// executive summary, chain of custody, blocked/allowed actions, wargame
    /// coverage, the full signed ledger replay, per-decision evidence and
    /// verification instructions with an explicit "what this does not prove"
    /// panel.
    Dossier(DossierArgs),
    /// Map a verified `.qat-proof` onto quoted framework provisions.
    ///
    /// The mapping is a data file (`standards/controls/mapping.json`, embedded
    /// in the binary). Each row quotes the provision, names the document,
    /// article, version and retrieval date, lists the proof fields that bear
    /// on it, and records `supports_in_part` or `does_not_address`. The shipped
    /// mapping does not emit `satisfies`. A partial row is not a compliance
    /// finding. `--public-key` pins the ledger key; without it, verification
    /// is consistency under the key embedded in the proof.
    Controls(ControlsArgs),
    /// Export or verify a self-contained offline evidence-room kit.
    ///
    /// The kit holds the proof, the pinned public key, a copy of this binary,
    /// the wasm verifier, a browser page that loads only kit files, checksums
    /// and instructions. Verification needs no network.
    EvidenceRoom {
        #[command(subcommand)]
        command: evidence::EvidenceCommands,
    },
    /// Export or apply a signed Immunity Capsule (a portable deny rule from a blocked record).
    ///
    /// `qat capsule export --record <id> --out x.capsule` derives an
    /// Ed25519-signed deny rule from a blocked ledger decision.
    /// `qat capsule apply x.capsule` verifies the signature (with optional
    /// `--issuer` pinning), persists the rule under
    /// `<home>/capsules/deny-rules.json`, appends a signed ledger record, and
    /// the proxy enforces applied rules over the T0 gate on future calls.
    Capsule {
        #[command(subcommand)]
        command: CapsuleCommands,
    },
    /// Seal a payload under a signed-evidence release policy and mark it released only when a pinned, bound offline proof passes.
    ///
    /// `qat escrow lock` stores a payload (base64 in the escrow file, or
    /// commitment-only with `--no-payload`) together with a release policy.
    /// `qat escrow check` verifies a `.qat-proof` offline with the same
    /// Ed25519 + BLAKE3 verification as `qat proof verify`, evaluates the
    /// policy over the signed `operator_decision` records, and only then
    /// records `released` and prints a release receipt bound to the proof
    /// head, payload SHA-256 and policy digest. A ledger key must be pinned
    /// (`--public-key`/`--pin-key`; `--allow-embedded-key` opts out) and the
    /// escrow should be bound to one proof head at lock time
    /// (`--expected-proof-head`; `--allow-unbound-proof` opts out). Failures
    /// keep the escrow locked and list exact reasons.
    ///
    /// This is a local gate, not a bank: no custody, no payment rail, no key
    /// management. The proof is signed, and every escrow write is signed with
    /// the operator Ed25519 key under the QAT home (`escrow-signing.key`);
    /// loading verifies that signature over every field before acting, so a
    /// flipped `state` or metadata field fails closed. Payload bytes are
    /// embedded base64 while locked. "Release" only sets a flag. See
    /// `docs/ESCROW.md`.
    Escrow {
        #[command(subcommand)]
        command: EscrowCommands,
    },
    /// Run one Wasm module in the qat-exec kernel and record the report in the ledger.
    Exec(exec::ExecArgs),
    /// Run an action in a trial sandbox, observe its real effects, rule on them, commit or roll back, and seal a proof-of-effect receipt.
    ///
    /// `qat aegis run --workspace DIR [--commit] -- <command...>` snapshots the
    /// workspace, copies it to a private trial directory, runs the command under
    /// OS confinement when available, diffs the real file effects, evaluates a
    /// declarative effect policy, optionally commits allowed effects with
    /// optimistic preconditions, and writes a signed `.qat-proof` plus a
    /// self-contained `.aegis.json` bundle. `qat aegis verify` checks the bundle
    /// offline. `qat aegis demo` runs a zero-setup allowed + blocked example.
    ///
    /// This is not a remote-attestation claim: confinement is real only when
    /// the receipt says `enforced: true`; the proof binds what the recorder
    /// observed and signed.
    #[command(visible_alias = "box", after_help = aegis::AEGIS_ABOUT)]
    Aegis(aegis::AegisArgs),
    /// Experimental local exact-call approval binding: request, sign, verify and durably consume.
    ///
    /// This wires the qat-approval prototype into the CLI for local flows:
    /// strict raw tool arguments -> canonical action envelope + approval
    /// digest -> Ed25519 ticket over a challenge nonce -> mandatory comparison
    /// of the supplied payload and target state -> durable single-use
    /// consumption. `webauthn-verify` checks pinned-key ES256/EdDSA assertions;
    /// `registry-verify` enforces a local credential-registry role/scope policy,
    /// envelope expiry and durable single-use consumption. This is not the
    /// final qat-exact-call wire profile: incomplete browser registration /
    /// attestation ceremony, no RFC 8785 JCS, no live remote target observation
    /// and no distributed registry. A separate experimental gateway wrapper and
    /// Aegis `approval-evidence` hash binding exist, but a signature never
    /// proves human intent or comprehension.
    Approve(approval::ApproveArgs),
    /// Experimental offline anchoring: deterministic RFC 6962 checkpoints, inclusion/consistency proofs, and a narrow RFC 3161 timestamp-token profile.
    Anchor(anchor::AnchorArgs),
    /// Live terminal readiness dashboard for the Aegis evidence room.
    ///
    /// Each frame re-runs real local checks: the allowed and blocked demo
    /// bundles verify, the tampered Lens sample is rejected, two copies of the
    /// allowed bundle compose to allow, and host confinement capability is
    /// probed. It reads shipped sample files and reports what it observed; it
    /// is a local self-check, not an external audit, and it launches no
    /// sandboxed child. `--once` prints one frame, `--json` emits one
    /// machine-readable report, and an interactive TTY refreshes live until
    /// Ctrl+C. Exit status is 0 when all required checks pass, 1 otherwise.
    AegisHud(aegis_hud::AegisHudArgs),
    /// Sign, verify and inspect offline provenance manifests for plugin/skill/MCP directories.
    ///
    /// `qat provenance keygen` creates an Ed25519 key pair; `sign` writes a
    /// `qat-provenance/1` manifest binding every file under a directory and its
    /// declared capabilities; `verify` rescans the directory under a pinned
    /// public key and fails closed; `inspect` summarizes a manifest without
    /// verifying it. Provenance proves key K signed the exact listed bytes and
    /// declared capabilities; it does not prove publisher identity, safety,
    /// revocation, expiry, install-time enforcement or absence of TOCTOU.
    Provenance(provenance::ProvenanceArgs),
    /// Launch the Flutter tactical HUD.
    Ui,
}

/// Capability-token subcommands.
#[derive(Debug, Subcommand)]
pub enum ScopeCommands {
    /// Mint a signed capability token, persisted in ~/.qat/scopes.
    Mint(ScopeMintArgs),
    /// List tokens visible to this issuer.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Revoke and tombstone a token id.
    Revoke { token_id: String },
    /// Evaluate one concrete action against the default-deny capability engine.
    Check {
        /// Operation to authorize, e.g. recon, fuzz, instrument, active-defense or exploit.
        #[arg(long)]
        operation: String,
        /// Target expression: bare IP/CIDR/SHA-256, or domain:, process:, sha256:.
        #[arg(long)]
        target: String,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// End with code 3 on DENY, for scripts. Without it a denial ends with 0.
        #[arg(long)]
        exit_code: bool,
    },
}

/// Arguments for `qat scope mint`.
#[derive(Debug, Args, Clone)]
pub struct ScopeMintArgs {
    /// CIDR or IP grant. Repeat for multiple networks.
    #[arg(long = "cidr")]
    pub cidrs: Vec<String>,
    /// Exact domain or *.wildcard grant. Repeat as needed.
    #[arg(long = "domain")]
    pub domains: Vec<String>,
    /// Exact process name grant. Repeat as needed.
    #[arg(long = "process")]
    pub processes: Vec<String>,
    /// Lowercase SHA-256 of an authorized binary. Repeat as needed.
    #[arg(long = "sha256")]
    pub binary_sha256: Vec<String>,
    /// Allowed operation (recon, fuzz, instrument, active-defense, exploit, mcp:<tool>), or *.
    #[arg(long = "operation", default_value = "*")]
    pub operations: Vec<String>,
    /// Validity duration: 15m, 1h, 24h, 7d.
    #[arg(long, default_value = "24h")]
    pub ttl: String,
    /// Principal printed inside the token.
    #[arg(long, default_value = "operator")]
    pub subject: String,
    /// Emit the complete token JSON.
    #[arg(long)]
    pub json: bool,
}

/// Mesh subcommands.
#[derive(Debug, Subcommand)]
pub enum MeshCommands {
    /// Connect to one QUIC address and exchange a single JSON hello. No discovery.
    Join {
        /// Remote QUIC socket address, e.g. 127.0.0.1:4433.
        peer: String,
        /// Server name expected in the peer certificate.
        #[arg(long, default_value = "localhost")]
        server_name: String,
        /// Optional message sent in the hello payload.
        #[arg(long)]
        message: Option<String>,
    },
    /// Listen for a bounded number of one-shot join requests. No peer list is kept.
    Serve {
        /// Bind address. Keep loopback by default.
        #[arg(long, default_value = "127.0.0.1:4443")]
        bind: String,
        /// Exit after handling this many requests.
        #[arg(long, default_value_t = 1)]
        once: u32,
    },
}

/// Ledger subcommands.
#[derive(Debug, Subcommand)]
pub enum LedgerCommands {
    /// Append one evidence-classed node to the signed hash chain.
    Append {
        /// Node kind: host, service, binary, symbol, vulnerability, exploit-chain, patch, decoy-node, syscall-event, skill-artifact.
        #[arg(long)]
        kind: String,
        /// Human-readable node label.
        #[arg(long)]
        label: String,
        /// Evidence class: observed or inferred. Must be named; nothing is assumed.
        #[arg(long)]
        evidence: String,
        /// Attribute in key=value form; value is parsed as JSON when valid. Repeatable.
        #[arg(long = "attribute")]
        attributes: Vec<String>,
        /// Parent node id or unique prefix. Repeatable.
        #[arg(long = "parent")]
        parents: Vec<String>,
        /// Emit full node JSON.
        #[arg(long)]
        json: bool,
    },
    /// Verify chain, hashes, signatures, parents and metadata anchor.
    Verify {
        #[arg(long)]
        json: bool,
    },
    /// Print current nodes.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Append one signed edge between two existing nodes.
    Edge {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        relation: String,
        #[arg(long, default_value = "observed")]
        evidence: String,
        #[arg(long)]
        json: bool,
    },
    /// Deterministically seed a benchmark ledger (100 hosts, 100 services,
    /// 50 binaries and 50 edges by default).
    Seed {
        /// Total number of records to append (>= 4).
        #[arg(long, default_value_t = 300)]
        records: usize,
        /// PRNG seed (decimal or 0x-prefixed hex).
        #[arg(long, default_value = "0x51A7")]
        seed: String,
        /// Base timestamp in Unix microseconds.
        #[arg(long, default_value_t = 1_767_225_600_000_000)]
        base_us: i64,
        #[arg(long)]
        json: bool,
    },
}

/// Proof subcommands.
#[derive(Debug, Subcommand)]
pub enum ProofCommands {
    /// Verify a `.qat-proof` JSON bundle without touching the ledger.
    Verify {
        path: PathBuf,
        /// Print a box-drawing receipt instead of the JSON summary.
        #[arg(long)]
        receipt: bool,
        /// Pin the ledger Ed25519 public key (64 lowercase hex): verification
        /// fails unless the bundle was signed by exactly this key. Without it
        /// the result is SELF-CONSISTENT ONLY under the key embedded in the
        /// bundle, which is not an identity check.
        #[arg(long, value_name = "HEX", alias = "pin-key")]
        public_key: Option<String>,
    },
    /// Create a selective-disclosure redacted projection of a signed proof.
    ///
    /// The original proof's BLAKE3 chain and Ed25519 signatures are verified
    /// first. Selected field values are replaced by salted BLAKE3 commitments
    /// in a separate `qat.redacted-proof/1` document; the original signature
    /// covers the ORIGINAL proof only and is never claimed to cover the
    /// redacted projection.
    ///
    /// `--fields` accepts repeatable/comma-separated selectors: RFC 6901 JSON
    /// Pointers (`/snapshot/records/0/node/label`), dotted paths
    /// (`snapshot.records.0.node.label`), or bare object key names (`label`,
    /// which match every copy of that key in the proof). Known mirror copies
    /// between `snapshot.records[*].node|edge` and `snapshot.nodes|edges[id]`
    /// are redacted together. With no `--fields`, every leaf value is redacted.
    ///
    /// `--reveal` keeps selected redacted fields as `openings` (original value
    /// + salt) or, for a container selector, keeps that subtree in the clear.
    ///
    /// Verify the result with `qat proof verify-redacted <OUT> --original
    /// <IN>`; without `--original` a verifier can only report
    /// `self-consistent-only`. See docs/PRIVACY.md for exact guarantees and
    /// non-guarantees.
    Redact {
        /// Signed `.qat-proof` to redact.
        #[arg(long)]
        proof: PathBuf,
        /// Write the `qat.redacted-proof/1` JSON projection here.
        #[arg(long)]
        out: PathBuf,
        /// Field selectors to redact (repeatable, comma-separated).
        #[arg(long, value_delimiter = ',', value_name = "SELECTOR")]
        fields: Vec<String>,
        /// Redacted fields/containers to reveal (repeatable, comma-separated).
        #[arg(long, value_delimiter = ',', value_name = "SELECTOR")]
        reveal: Vec<String>,
    },
    /// Verify a `qat.redacted-proof/1` projection, ideally with its original proof.
    ///
    /// Recomputes every salted BLAKE3 field commitment and every opening. With
    /// `--original <proof>` it also verifies the original Sijill proof end to
    /// end (BLAKE3 chain + Ed25519 signatures, optional `--public-key` pin) and
    /// requires every unredacted value and every commitment to match it; only
    /// then is the verdict `verified-against-original`. Without `--original`
    /// the verdict is at most `self-consistent-only`. The redacted projection
    /// itself is never signed.
    VerifyRedacted {
        /// Redacted projection JSON produced by `qat proof redact`.
        path: PathBuf,
        /// The exact original signed `.qat-proof` the projection was made from.
        #[arg(long, value_name = "PROOF")]
        original: Option<PathBuf>,
        /// Pin the original ledger Ed25519 public key (64 lowercase hex).
        #[arg(long, value_name = "HEX", alias = "pin-key")]
        public_key: Option<String>,
    },
}

/// T0 decision-core subcommands (no model, no network, no API key).
#[derive(Debug, Subcommand)]
pub enum BrainCommands {
    /// Evaluate one decision request and print exactly one JSON object on stdout.
    ///
    /// The request is an inline-scope JSON document (see
    /// `crates/qat-brain/README.md`). A decision is printed for allow, review
    /// and deny; diagnostics go to stderr.
    #[command(
        after_help = "Exit codes: 0 = allow or review; 3 = deny; 1 = unreadable or malformed input; 2 = CLI usage error.\nOutput: exactly one compact JSON object on stdout, with tier, verdict, reasons, evidence_refs, policy_version and decision_hash."
    )]
    Decide {
        /// Request JSON file path, or `-` to read the request JSON from stdin.
        #[arg(long)]
        input: String,
        /// Accepted for compatibility; the output is always one JSON object.
        #[arg(long)]
        json: bool,
    },
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn decode_output(bytes: &[u8]) -> String {
    if bytes.len() >= 2
        && bytes
            .chunks(2)
            .filter(|pair| pair.len() == 2 && pair[1] == 0)
            .count()
            > bytes.len() / 4
    {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn run_capture(program: &str, args: &[&str]) -> Option<(i32, String, String)> {
    let output = Command::new(program).args(args).output().ok()?;
    let stdout = decode_output(&output.stdout).trim().to_string();
    let stderr = decode_output(&output.stderr).trim().to_string();
    Some((output.status.code().unwrap_or(-1), stdout, stderr))
}

fn first_line(text: &str) -> String {
    text.lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string()
}

fn find_program(name: &str) -> Option<PathBuf> {
    if cfg!(windows) {
        let output = Command::new("where.exe").arg(name).output().ok()?;
        let text = decode_output(&output.stdout);
        let first = text.lines().find(|line| !line.trim().is_empty())?;
        let path = PathBuf::from(first.trim());
        path.exists().then_some(path)
    } else {
        let output = Command::new("which").arg(name).output().ok()?;
        let text = decode_output(&output.stdout);
        let first = text.lines().find(|line| !line.trim().is_empty())?;
        let path = PathBuf::from(first.trim());
        path.exists().then_some(path)
    }
}

fn flutter_program() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("QAT_FLUTTER") {
        let path = PathBuf::from(explicit);
        if path.exists() {
            return Some(path);
        }
    }
    if let Some(found) = find_program(if cfg!(windows) {
        "flutter.bat"
    } else {
        "flutter"
    }) {
        return Some(found);
    }
    for candidate in ["C:\\flutter\\bin\\flutter.bat", "C:\\flutter\\bin\\flutter"] {
        let path = PathBuf::from(candidate);
        if path.exists() {
            return Some(path);
        }
    }
    None
}

fn zword_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(explicit) = std::env::var("QAT_ZWORD_BIN") {
        paths.push(PathBuf::from(explicit));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            paths.push(
                dir.join("tools")
                    .join(if cfg!(windows) { "zword.exe" } else { "zword" }),
            );
            paths.push(dir.join(if cfg!(windows) { "zword.exe" } else { "zword" }));
        }
    }
    paths.push(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools")
            .join(if cfg!(windows) { "zword.exe" } else { "zword" }),
    );
    paths
}

/// Locate the bundled Apache-2.0 zword binary.
pub fn find_zword() -> Option<PathBuf> {
    zword_candidates().into_iter().find(|path| path.is_file())
}

/// Locate the Flutter release HUD executable.
pub fn find_hud() -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        "qat-hud.exe"
    } else {
        "qat-hud"
    };
    let plain_hud = if cfg!(windows) { "qat.exe" } else { "qat" };
    let mut candidates = Vec::new();
    if let Ok(explicit) = std::env::var("QAT_HUD_BIN") {
        candidates.push(PathBuf::from(explicit));
    }
    let current = std::env::current_exe().ok();
    if let Some(dir) = current.as_ref().and_then(|exe| exe.parent()) {
        candidates.push(dir.join(exe_name));
        let candidate = dir.join(plain_hud);
        if current
            .as_ref()
            .map(|exe| exe.as_path() != candidate.as_path())
            .unwrap_or(true)
        {
            candidates.push(candidate);
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let release = if cfg!(windows) {
        manifest.join("../../app/build/windows/x64/runner/Release/qat.exe")
    } else {
        manifest.join("../../app/build/linux/x64/release/bundle/qat")
    };
    candidates.push(release);
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("app/build/windows/x64/runner/Release/qat.exe"));
    }
    candidates.into_iter().find(|path| path.is_file())
}

/// Launch the Flutter HUD and return its process id.
pub fn launch_hud(args: &[String]) -> Result<u32> {
    let hud = find_hud().ok_or_else(|| {
        anyhow!(
            "no Flutter HUD binary found; build it with `flutter build windows --release` in qat/app or set QAT_HUD_BIN"
        )
    })?;
    let mut command = Command::new(&hud);
    command.args(args);
    if let Some(dir) = hud.parent() {
        command.current_dir(dir);
    }
    let child = command
        .spawn()
        .with_context(|| format!("launching {}", hud.display()))?;
    Ok(child.id())
}

fn powershell_rows(script: &str) -> Vec<String> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", script])
        .output();
    match output {
        Ok(result) => decode_output(&result.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn wsl_status() -> Value {
    match run_capture("wsl", &["--status"]) {
        Some((code, stdout, stderr)) => classify_wsl_status(code, &format!("{stdout}\n{stderr}")),
        None => json!({"state": "unavailable", "reason": "wsl executable not found"}),
    }
}

/// WSL is available only when `wsl --status` exits 0 and a status line ends
/// with the default version `1` or `2`. Those digits stay the same when the
/// label is localized. A missing install, a disabled optional component, a
/// non-zero exit, or output that does not confirm WSL is reported as
/// unavailable. The previous check treated any text that did not contain
/// "not installed" as available.
fn classify_wsl_status(exit_code: i32, output: &str) -> Value {
    let cleaned = output.replace('\0', "");
    let normalized = cleaned.to_ascii_lowercase();
    let missing = normalized.contains("not installed")
        || normalized.contains("not enabled")
        || normalized.contains("optional component")
        || normalized.contains("wsl --install")
        || normalized.contains("wsl.exe --install");
    let confirmed = cleaned.lines().any(|line| {
        let line = line.trim();
        line.ends_with(": 1")
            || line.ends_with(": 2")
            || line.ends_with(":1")
            || line.ends_with(":2")
    });
    if exit_code == 0 && confirmed && !missing {
        json!({
            "state": "available",
            "detail": first_line(output),
            "exit_code": exit_code,
        })
    } else {
        let reason = if missing || exit_code != 0 || output.trim().is_empty() {
            "Windows Subsystem for Linux is not installed on this host"
        } else {
            "wsl --status did not confirm that WSL is installed"
        };
        json!({
            "state": "unavailable",
            "reason": reason,
            "exit_code": exit_code,
        })
    }
}

fn provision_wasm_target() -> Value {
    let installed = run_capture("rustup", &["target", "list", "--installed"])
        .map(|(_, stdout, _)| stdout.lines().any(|line| line.trim() == "wasm32-wasip2"))
        .unwrap_or(false);
    if installed {
        return json!({"ok": true, "action": "already_installed", "target": "wasm32-wasip2"});
    }
    match run_capture("rustup", &["target", "add", "wasm32-wasip2"]) {
        Some((0, stdout, stderr)) => json!({
            "ok": true,
            "action": "installed",
            "target": "wasm32-wasip2",
            "detail": first_line(if stdout.is_empty() { &stderr } else { &stdout }),
        }),
        Some((code, stdout, stderr)) => json!({
            "ok": false,
            "action": "install_failed",
            "target": "wasm32-wasip2",
            "exit_code": code,
            "detail": format!("{stdout}\n{stderr}").trim(),
        }),
        None => json!({"ok": false, "action": "rustup_missing", "target": "wasm32-wasip2"}),
    }
}

fn toolchain_report() -> Value {
    let flutter_path = flutter_program();
    let flutter_line = flutter_path
        .as_ref()
        .and_then(|path| run_capture(&path.display().to_string(), &["--version"]))
        .map(|(_, stdout, _)| stdout.lines().take(4).collect::<Vec<_>>().join(" | "))
        .unwrap_or_default();
    let mut report = serde_json::Map::new();
    for (name, args) in [
        ("rustc", vec!["--version"]),
        ("cargo", vec!["--version"]),
        ("rustup", vec!["--version"]),
        ("python", vec!["--version"]),
        ("uv", vec!["--version"]),
        ("node", vec!["--version"]),
        ("git", vec!["--version"]),
    ] {
        let value = run_capture(name, &args)
            .map(|(_, stdout, stderr)| {
                first_line(if stdout.is_empty() { &stderr } else { &stdout })
            })
            .filter(|line| !line.is_empty());
        report.insert(name.to_string(), json!(value));
    }
    report.insert(
        "flutter".to_string(),
        json!(if flutter_line.is_empty() {
            None
        } else {
            Some(flutter_line)
        }),
    );
    report.insert(
        "flutter_path".to_string(),
        json!(flutter_path.map(|path| path.display().to_string())),
    );
    let is_installed = |name: &str| find_program(name).map(|path| path.display().to_string());
    report.insert(
        "flutter_rust_bridge_codegen".to_string(),
        json!(is_installed("flutter_rust_bridge_codegen")),
    );
    let wasm = run_capture("rustup", &["target", "list", "--installed"])
        .map(|(_, stdout, _)| stdout.lines().any(|line| line.trim() == "wasm32-wasip2"))
        .unwrap_or(false);
    report.insert("wasm32_wasip2".to_string(), json!(wasm));
    Value::Object(report)
}

fn hardware_report() -> Value {
    let video =
        powershell_rows("Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name }");
    let npu = powershell_rows("Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match '\\bNPU\\b|AI Boost|Neural' } | ForEach-Object { $_.Name }");
    let gpu_joined = video.join(" ; ").to_ascii_lowercase();
    let npu_joined = npu.join(" ; ").to_ascii_lowercase();
    json!({
        "gpus": video,
        "npus": npu,
        "intel_arc_igpu": gpu_joined.contains("arc"),
        "nvidia_cuda_candidate": gpu_joined.contains("nvidia"),
        "intel_npu_candidate": npu_joined.contains("ai boost") || npu_joined.contains("npu") || npu_joined.contains("neural"),
        "directml_build_supported": qat_core_lib::router::directml_build_supported(),
    })
}

/// Collect the complete doctor report. `fix` provisions only safe local items.
pub fn collect_doctor(runtime: &QatRuntime, fix: bool) -> Value {
    let mut fixes = Vec::new();
    let toolchain = toolchain_report();
    if fix {
        if toolchain["wasm32_wasip2"] != true {
            fixes.push(provision_wasm_target());
        } else {
            fixes.push(
                json!({"ok": true, "action": "already_installed", "target": "wasm32-wasip2"}),
            );
        }
        for relative in ["models", "proofs", "scopes", "mesh"] {
            let path = runtime.data_dir.join(relative);
            let result = std::fs::create_dir_all(&path);
            fixes.push(json!({"ok": result.is_ok(), "action": "ensure_dir", "path": path.display().to_string()}));
        }
    }
    let backend = runtime.router.backend_report();
    let route = runtime.router.route();
    let route_text = match &route {
        RouteDecision::Cloud { model, .. } => format!("cloud:{model}"),
        RouteDecision::Local { reason } => format!("local:{reason:?}"),
    };
    let ledger = runtime.ledger.verify();
    let (ledger_valid, ledger_issues) = match &ledger {
        Ok(report) => (report.valid, report.issues.clone()),
        Err(error) => (false, vec![error.to_string()]),
    };
    let token_count = runtime
        .scope
        .tokens()
        .map(|tokens| tokens.len())
        .unwrap_or(0);
    let zword = find_zword();
    let hud = find_hud();
    let wsl = wsl_status();
    let flutter_ok = toolchain["flutter"].is_string() || toolchain["flutter_path"].is_string();
    let wasm_ok = toolchain["wasm32_wasip2"] == true;
    let attestation = attestation::collect_attestation(runtime.ledger.key_path());
    let tpm_state = attestation["tpm"]["state"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    let mut warnings = Vec::new();
    if wsl["state"] != "available" {
        warnings.push("WSL2/Linux is unavailable: Ring-0 eBPF runtime verification is UNVERIFIED; generated policy and host-neutral checks remain usable.".to_string());
    }
    if zword.is_none() {
        warnings.push(
            "zword binary not found (set QAT_ZWORD_BIN); qat-re decompilation requires it."
                .to_string(),
        );
    }
    if hud.is_none() {
        warnings.push(
            "Flutter HUD qat.exe not built yet; run `flutter build windows --release` in qat/app."
                .to_string(),
        );
    }
    let checks = vec![
        json!({"name": "ledger_integrity", "ok": ledger_valid, "required": true, "detail": ledger_issues}),
        json!({"name": "wasm32_wasip2", "ok": wasm_ok, "required": false, "detail": "rustup target; needed to build preview Wasm tools, not to run the installed CLI"}),
        json!({"name": "flutter_toolchain", "ok": flutter_ok, "required": false, "detail": toolchain["flutter"]}),
        json!({"name": "zword", "ok": zword.is_some(), "required": false, "detail": zword.as_ref().map(|p| p.display().to_string())}),
        json!({"name": "hud_release", "ok": hud.is_some(), "required": false, "detail": hud.as_ref().map(|p| p.display().to_string())}),
        json!({"name": "wsl2", "ok": wsl["state"] == "available", "required": false, "detail": wsl}),
        json!({
            "name": "tpm",
            "ok": tpm_state == "ready",
            "required": false,
            "detail": format!("state={tpm_state}; {} (presence/readiness probe only, not attestation)", attestation["tpm"]["detail"].as_str().unwrap_or(""))
        }),
    ];
    let ok = ledger_valid;
    json!({
        "ok": ok,
        "component": "qat-doctor",
        "version": env!("CARGO_PKG_VERSION"),
        "generated_utc": now_iso(),
        "platform": {"os": std::env::consts::OS, "arch": std::env::consts::ARCH, "family": std::env::consts::FAMILY},
        "data_dir": runtime.data_dir.display().to_string(),
        "toolchain": toolchain,
        "hardware": hardware_report(),
        "attestation": attestation,
        "tpm": tpm_state,
        "signing_key": attestation::SIGNING_KEY_LABEL,
        "wsl2": wsl,
        "linux_ring0": {
            "status": "UNVERIFIED",
            "reason": if wsl["state"] == "available" { "WSL2 present but eBPF runtime not executed by doctor" } else { "WSL2 is not installed on this host" }
        },
        "runtime": {
            "ledger_valid": ledger_valid,
            "ledger_issues": ledger_issues,
            "records": runtime.ledger.len().unwrap_or(0),
            "head": runtime.ledger.head().unwrap_or(None),
            "scope_tokens": token_count,
            "scope_issuer": runtime.scope.public_key_hex(),
            "route": route,
            "route_label": route_text,
            "local_backend": backend,
            "zword": zword.as_ref().map(|p| p.display().to_string()),
            "hud": hud.as_ref().map(|p| p.display().to_string()),
        },
        "checks": checks,
        "warnings": warnings,
        "fixes": fixes,
    })
}

/// Human-readable doctor output.
pub fn render_doctor(report: &Value) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "QAT {VERSION} doctor",
        VERSION = env!("CARGO_PKG_VERSION")
    ));
    lines.push(format!(
        "generated: {}",
        report["generated_utc"].as_str().unwrap_or("-")
    ));
    lines.push(format!(
        "data dir:  {}",
        report["data_dir"].as_str().unwrap_or("-")
    ));
    lines.push(String::new());
    lines.push("CHECKS".to_string());
    if let Some(checks) = report["checks"].as_array() {
        for check in checks {
            let ok = check["ok"] == true;
            let required = check["required"] == true;
            let mark = if ok {
                "OK"
            } else if required {
                "FAIL"
            } else {
                "WARN"
            };
            lines.push(format!(
                "  [{mark:<4}] {:<24} {}",
                check["name"].as_str().unwrap_or("?"),
                match &check["detail"] {
                    Value::String(text) => text.clone(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                }
            ));
        }
    }
    lines.push(String::new());
    lines.push("RUNTIME".to_string());
    let runtime = &report["runtime"];
    lines.push(format!(
        "  route:        {}",
        runtime["route_label"].as_str().unwrap_or("-")
    ));
    lines.push(format!(
        "  ledger:       valid={} records={} head={}",
        runtime["ledger_valid"],
        runtime["records"],
        runtime["head"].as_str().unwrap_or("(empty)")
    ));
    lines.push(format!(
        "  scope:        {} token(s), issuer {}",
        runtime["scope_tokens"],
        runtime["scope_issuer"].as_str().unwrap_or("-")
    ));
    if let Some(zword) = runtime["zword"].as_str() {
        lines.push(format!("  zword:        {zword}"));
    }
    if let Some(hud) = runtime["hud"].as_str() {
        lines.push(format!("  hud:          {hud}"));
    }
    lines.push(format!(
        "  local ORT:    available={}",
        runtime["local_backend"]["ort_runtime_available"]
    ));
    lines.push(format!(
        "  DirectML:     build={} active={} cpu_fallback={}",
        runtime["local_backend"]["directml_build_supported"],
        runtime["local_backend"]["directml_active"],
        runtime["local_backend"]["cpu_fallback_used"]
    ));
    lines.push(String::new());
    lines.push("HARDWARE".to_string());
    let hardware = &report["hardware"];
    lines.push(format!(
        "  GPUs: {}",
        hardware["gpus"]
            .as_array()
            .map(|items| items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ; "))
            .unwrap_or_default()
    ));
    lines.push(format!(
        "  NPUs: {}",
        hardware["npus"]
            .as_array()
            .map(|items| items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ; "))
            .unwrap_or_default()
    ));
    if report["attestation"].is_object() {
        lines.extend(attestation::render_attestation_lines(
            &report["attestation"],
        ));
    }
    lines.push(String::new());
    lines.push("LINUX / RING-0".to_string());
    lines.push(format!(
        "  status: {} — {}",
        report["linux_ring0"]["status"]
            .as_str()
            .unwrap_or("UNVERIFIED"),
        report["linux_ring0"]["reason"]
            .as_str()
            .unwrap_or("not verified")
    ));
    if let Some(warnings) = report["warnings"].as_array() {
        if !warnings.is_empty() {
            lines.push(String::new());
            lines.push("WARNINGS".to_string());
            for warning in warnings {
                lines.push(format!("  - {}", warning.as_str().unwrap_or("")));
            }
        }
    }
    lines.join("\n")
}

/// Run `qat scope mint`.
pub fn run_scope_mint(runtime: &QatRuntime, args: &ScopeMintArgs) -> Result<Value> {
    let ttl_secs = parse_ttl(&args.ttl).map_err(|error| anyhow!(error.to_string()))?;
    let token = runtime
        .scope
        .mint(MintRequest {
            subject: args.subject.clone(),
            cidrs: args.cidrs.clone(),
            domains: args.domains.clone(),
            processes: args.processes.clone(),
            binary_sha256: args.binary_sha256.clone(),
            operations: args.operations.clone(),
            ttl_secs,
        })
        .map_err(|error| anyhow!(error.to_string()))?;
    Ok(serde_json::to_value(&token)?)
}

/// Run `qat replay`.
pub fn run_replay(
    runtime: &QatRuntime,
    target: &str,
    proof: Option<&Path>,
    json_output: bool,
) -> Result<()> {
    let snapshot = runtime
        .ledger
        .checkout(target)
        .map_err(|error| anyhow!(error.to_string()))?;
    let integrity = runtime
        .ledger
        .verify()
        .map_err(|error| anyhow!(error.to_string()))?;
    if let Some(path) = proof {
        let bundle = runtime
            .ledger
            .write_sijill(target, path)
            .map_err(|error| anyhow!(error.to_string()))?;
        eprintln!(
            "sijill exported: {} (head {}, {} records, verified={})",
            path.display(),
            bundle.head(),
            bundle.record_count(),
            bundle.verify().is_ok()
        );
    }
    if json_output {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
        return Ok(());
    }
    println!("QAT time-travel audit");
    println!(
        "target:       {}",
        if target.is_empty() { "(head)" } else { target }
    );
    println!(
        "head:         {}",
        if snapshot.head.is_empty() {
            "(empty)"
        } else {
            &snapshot.head
        }
    );
    println!("as_of_us:     {}", snapshot.as_of_us);
    println!(
        "as_of_utc:    {}",
        chrono::DateTime::<Utc>::from_timestamp_micros(snapshot.as_of_us)
            .map(|value| value.to_rfc3339_opts(SecondsFormat::Millis, true))
            .unwrap_or_else(|| "-".to_string())
    );
    println!("records:      {}", snapshot.records.len());
    println!("nodes:        {}", snapshot.nodes.len());
    println!("edges:        {}", snapshot.edges.len());
    println!(
        "integrity:    {} ({} issue(s)){}",
        if integrity.valid { "VALID" } else { "INVALID" },
        integrity.issues.len(),
        if integrity.issues.is_empty() {
            String::new()
        } else {
            format!("\nissues: {}", integrity.issues.join(" | "))
        }
    );
    println!();
    println!("OBSERVED / INFERRED STATE");
    for node in snapshot.nodes.values() {
        println!(
            "  #{:<4} {:<14} {:<10} {}  {}",
            node.sequence,
            serde_json::to_value(node.kind)
                .ok()
                .and_then(|value| value.as_str().map(ToOwned::to_owned))
                .unwrap_or_else(|| "Node".to_string()),
            if node.evidence == EvidenceClass::Observed {
                "OBSERVED"
            } else {
                "INFERRED"
            },
            &node.id[..node.id.len().min(12)],
            node.label
        );
    }
    for edge in snapshot.edges.values() {
        println!(
            "  #{:<4} {:<14} {:<10} {} → {}",
            edge.sequence,
            "Edge",
            if edge.evidence == EvidenceClass::Observed {
                "OBSERVED"
            } else {
                "INFERRED"
            },
            &edge.from[..edge.from.len().min(10)],
            &edge.to[..edge.to.len().min(10)]
        );
    }
    Ok(())
}

async fn run_mesh_join(
    runtime: &QatRuntime,
    peer: &str,
    server_name: &str,
    message: Option<&str>,
) -> Result<()> {
    let addr = tokio::net::lookup_host(peer)
        .await
        .with_context(|| format!("resolving {peer}"))?
        .next()
        .ok_or_else(|| anyhow!("no address resolved for {peer}"))?;
    let pki_dir = runtime.data_dir.join("mesh");
    let endpoint = QuicMeshEndpoint::bind("127.0.0.1:0".parse()?, &pki_dir, "qat-cli")
        .map_err(|error| anyhow!(error.to_string()))?;
    let connection =
        tokio::time::timeout(Duration::from_secs(15), endpoint.connect(addr, server_name))
            .await
            .map_err(|_| anyhow!("QUIC connect timed out"))?
            .map_err(|error| anyhow!(error.to_string()))?;
    let payload = json!({
        "event": "mesh.join",
        "node": "qat-cli",
        "version": env!("CARGO_PKG_VERSION"),
        "message": message.unwrap_or("hello from qat"),
        "timestamp_utc": now_iso(),
    });
    let frame =
        MeshFrame::json("mesh.join", &payload).map_err(|error| anyhow!(error.to_string()))?;
    let reply = tokio::time::timeout(Duration::from_secs(15), connection.rpc(&frame))
        .await
        .map_err(|_| anyhow!("QUIC RPC timed out"))?
        .map_err(|error| anyhow!(error.to_string()))?;
    let reply_value: Value = reply
        .json_payload()
        .map_err(|error| anyhow!(error.to_string()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "peer": addr.to_string(),
            "server_name": server_name,
            "alpn": connection.alpn_protocol(),
            "reply": reply_value,
        }))?
    );
    Ok(())
}

async fn run_mesh_serve(runtime: &QatRuntime, bind: &str, once: u32) -> Result<()> {
    let addr = tokio::net::lookup_host(bind)
        .await
        .with_context(|| format!("resolving {bind}"))?
        .next()
        .ok_or_else(|| anyhow!("no address resolved for {bind}"))?;
    let pki_dir = runtime.data_dir.join("mesh");
    let endpoint = QuicMeshEndpoint::bind(addr, &pki_dir, "qat-cli-server")
        .map_err(|error| anyhow!(error.to_string()))?;
    println!("QAT mesh listener: {}", endpoint.local_addr());
    for _ in 0..once {
        let connection = tokio::time::timeout(Duration::from_secs(60), endpoint.accept())
            .await
            .map_err(|_| anyhow!("waiting for peer timed out"))?
            .map_err(|error| anyhow!(error.to_string()))?;
        let request = tokio::time::timeout(Duration::from_secs(15), connection.accept_rpc())
            .await
            .map_err(|_| anyhow!("waiting for RPC timed out"))?
            .map_err(|error| anyhow!(error.to_string()))?;
        let received: Value = request
            .frame
            .json_payload()
            .unwrap_or_else(|_| json!({"raw_bytes": request.frame.payload.len()}));
        eprintln!(
            "mesh join from {:?}: {}",
            connection.remote_address(),
            received
        );
        let reply = json!({
            "event": "mesh.joined",
            "node": "qat-cli-server",
            "version": env!("CARGO_PKG_VERSION"),
            "remote": connection.remote_address().to_string(),
            "alpn": connection.alpn_protocol(),
            "timestamp_utc": now_iso(),
            "echo": received,
        });
        let frame =
            MeshFrame::json("mesh.joined", &reply).map_err(|error| anyhow!(error.to_string()))?;
        request
            .respond(&frame)
            .await
            .map_err(|error| anyhow!(error.to_string()))?;
        // Keep the QUIC connection alive briefly so the peer can ACK the reply
        // before a one-shot listener exits and drops its endpoint.
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(())
}

/// Read, parse and decide one T0 request from `input` (`-` reads stdin).
///
/// This is the testable core of `qat brain decide`: it never exits the
/// process. The caller maps the returned [`Verdict`] to a process exit code
/// with [`Verdict::exit_code`] (0 allow/review, 3 deny).
pub fn execute_brain_decide(input: &str) -> Result<Decision> {
    let raw = if input == "-" {
        std::io::read_to_string(std::io::stdin())
            .context("reading the brain decision request from stdin")?
    } else {
        std::fs::read_to_string(input)
            .with_context(|| format!("reading brain decision request {input}"))?
    };
    qat_brain::decide_json(&raw).map_err(|error| anyhow!(error))
}

/// Dispatch a parsed command. `None` launches the HUD.
pub fn run(cli: Cli) -> Result<()> {
    match cli.command {
        None => {
            let pid = launch_hud(&[])?;
            println!("QAT HUD launched (pid {pid})");
            Ok(())
        }
        Some(Commands::Ui) => {
            let pid = launch_hud(&[])?;
            println!("QAT HUD launched (pid {pid})");
            Ok(())
        }
        Some(Commands::Doctor { fix, json }) => {
            let runtime = QatRuntime::open_default().map_err(|error| anyhow!(error.to_string()))?;
            let report = collect_doctor(&runtime, fix);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", render_doctor(&report));
            }
            if report["ok"] == true {
                Ok(())
            } else {
                Err(anyhow!("doctor required checks failed"))
            }
        }
        Some(Commands::Scope { command }) => {
            let runtime = QatRuntime::open_default().map_err(|error| anyhow!(error.to_string()))?;
            match command {
                ScopeCommands::Mint(args) => {
                    let token = run_scope_mint(&runtime, &args)?;
                    if args.json {
                        println!("{}", serde_json::to_string_pretty(&token)?);
                    } else {
                        println!("capability minted");
                        println!("id:        {}", token["id"].as_str().unwrap_or("-"));
                        println!("subject:   {}", token["subject"].as_str().unwrap_or("-"));
                        println!("expires:   {}", token["expires_at_us"]);
                        println!(
                            "file:      {}/scopes/{}.qat-scope",
                            runtime.data_dir.display(),
                            token["id"].as_str().unwrap_or("-")
                        );
                        println!("operations: {}", token["grants"]["operations"]);
                        println!("domains:   {}", token["grants"]["domains"]);
                        println!("cidrs:     {}", token["grants"]["cidrs"]);
                    }
                }
                ScopeCommands::List { json } => {
                    let tokens = runtime
                        .scope
                        .tokens()
                        .map_err(|error| anyhow!(error.to_string()))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&tokens)?);
                    } else {
                        println!("scope issuer: {}", runtime.scope.public_key_hex());
                        if tokens.is_empty() {
                            println!("no capability tokens; default-deny is active");
                        }
                        let now = Utc::now().timestamp_micros();
                        for token in tokens {
                            let state = if token.not_before_us <= now && now < token.expires_at_us {
                                "ACTIVE"
                            } else {
                                "INACTIVE"
                            };
                            println!(
                                "{}  {:<8}  {}  expires {}",
                                token.id, state, token.subject, token.expires_at_us
                            );
                        }
                    }
                }
                ScopeCommands::Revoke { token_id } => {
                    let removed = runtime
                        .scope
                        .revoke(&token_id)
                        .map_err(|error| anyhow!(error.to_string()))?;
                    println!(
                        "{}",
                        json!({"ok": true, "token_id": token_id, "removed": removed})
                    );
                }
                ScopeCommands::Check {
                    operation,
                    target,
                    json,
                    exit_code,
                } => {
                    let parsed =
                        parse_scope_target(&target).map_err(|error| anyhow!(error.to_string()))?;
                    let request = ActionRequest::new(operation, parsed);
                    let report = match runtime.scope.authorize(request) {
                        Ok(authorization) => {
                            json!({"allowed": true, "authorization": authorization})
                        }
                        Err(denied) => json!({"allowed": false, "denied": denied}),
                    };
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else if report["allowed"] == true {
                        println!(
                            "ALLOW {}",
                            report["authorization"]["token_id"].as_str().unwrap_or("-")
                        );
                    } else {
                        println!(
                            "DENY  {}",
                            report["denied"]["reason"].as_str().unwrap_or("denied")
                        );
                    }
                    if exit_code && report["allowed"] != true {
                        use std::io::Write as _;
                        std::io::stdout().flush()?;
                        std::process::exit(3);
                    }
                }
            }
            Ok(())
        }
        Some(Commands::Replay {
            target,
            proof,
            json,
        }) => {
            let runtime = QatRuntime::open_default().map_err(|error| anyhow!(error.to_string()))?;
            run_replay(&runtime, &target, proof.as_deref(), json)
        }
        Some(Commands::Mesh { command }) => {
            let runtime = QatRuntime::open_default().map_err(|error| anyhow!(error.to_string()))?;
            let handle = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            match command {
                MeshCommands::Join {
                    peer,
                    server_name,
                    message,
                } => handle.block_on(run_mesh_join(
                    &runtime,
                    &peer,
                    &server_name,
                    message.as_deref(),
                )),
                MeshCommands::Serve { bind, once } => {
                    handle.block_on(run_mesh_serve(&runtime, &bind, once))
                }
            }
        }
        Some(Commands::Ledger { command }) => {
            let runtime = QatRuntime::open_default().map_err(|error| anyhow!(error.to_string()))?;
            match command {
                LedgerCommands::Append {
                    kind,
                    label,
                    evidence,
                    attributes,
                    parents,
                    json,
                } => {
                    let kind_key = kind.to_ascii_lowercase().replace('-', "_");
                    let node_kind = NodeKind::from_name(&kind_key).ok_or_else(|| {
                        anyhow!(
                            "unknown node kind `{kind}`; valid: {}",
                            NodeKind::ALL
                                .iter()
                                .map(|kind| kind.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    })?;
                    let evidence_class = EvidenceClass::from_name(&evidence.to_ascii_lowercase())
                        .ok_or_else(|| {
                        anyhow!("unknown evidence class `{evidence}`; use observed or inferred")
                    })?;
                    let mut parsed_attributes = std::collections::BTreeMap::new();
                    for pair in attributes {
                        let (key, value) = pair
                            .split_once('=')
                            .ok_or_else(|| anyhow!("attribute must be key=value: {pair}"))?;
                        let parsed: Value = serde_json::from_str(value)
                            .unwrap_or_else(|_| Value::String(value.to_string()));
                        parsed_attributes.insert(key.to_string(), parsed);
                    }
                    let node = runtime
                        .ledger
                        .append_node(NodeDraft {
                            kind: node_kind,
                            label,
                            attributes: parsed_attributes,
                            evidence: evidence_class,
                            parents,
                            created_at_us: None,
                        })
                        .map_err(|error| anyhow!(error.to_string()))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&node)?);
                    } else {
                        println!("appended {} #{} {}", node.kind, node.sequence, node.id);
                        println!("label: {}", node.label);
                        println!("blake3: {}", node.blake3);
                        println!("sha256: {}", node.sha256);
                        println!("evidence: {}", node.evidence);
                    }
                }
                LedgerCommands::Verify { json } => {
                    let report = runtime
                        .ledger
                        .verify()
                        .map_err(|error| anyhow!(error.to_string()))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        println!(
                            "ledger {} · {} record(s) · head {}",
                            if report.valid { "VALID" } else { "INVALID" },
                            report.records,
                            if report.head.is_empty() {
                                "(empty)"
                            } else {
                                &report.head
                            }
                        );
                        for issue in &report.issues {
                            println!("  - {issue}");
                        }
                    }
                    if !report.valid {
                        return Err(anyhow!("ledger integrity verification failed"));
                    }
                }
                LedgerCommands::List { json } => {
                    let snapshot = runtime
                        .ledger
                        .checkout("")
                        .map_err(|error| anyhow!(error.to_string()))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&snapshot)?);
                    } else {
                        for node in snapshot.nodes.values() {
                            println!(
                                "#{:<4} {:<14} {:<8} {}  {}",
                                node.sequence,
                                node.kind,
                                node.evidence,
                                &node.id[..node.id.len().min(12)],
                                node.label
                            );
                        }
                        println!(
                            "{} node(s), {} edge(s), head {}",
                            snapshot.nodes.len(),
                            snapshot.edges.len(),
                            if snapshot.head.is_empty() {
                                "(empty)"
                            } else {
                                &snapshot.head
                            }
                        );
                    }
                }
                LedgerCommands::Edge {
                    from,
                    to,
                    relation,
                    evidence,
                    json,
                } => {
                    let evidence_class = EvidenceClass::from_name(&evidence.to_ascii_lowercase())
                        .ok_or_else(|| {
                        anyhow!("unknown evidence class `{evidence}`; use observed or inferred")
                    })?;
                    let edge = runtime
                        .ledger
                        .append_edge(EdgeDraft {
                            from,
                            to,
                            relation,
                            evidence: evidence_class,
                            created_at_us: None,
                        })
                        .map_err(|error| anyhow!(error.to_string()))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&edge)?);
                    } else {
                        println!("appended edge #{} {}", edge.sequence, edge.id);
                        println!("relation: {}", edge.relation);
                    }
                }
                LedgerCommands::Seed {
                    records,
                    seed,
                    base_us,
                    json,
                } => {
                    if records < 4 {
                        return Err(anyhow!("--records must be at least 4"));
                    }
                    let seed_value = if let Some(hex) =
                        seed.strip_prefix("0x").or_else(|| seed.strip_prefix("0X"))
                    {
                        u64::from_str_radix(hex, 16)
                            .map_err(|_| anyhow!("invalid hex seed `{seed}`"))?
                    } else {
                        seed.parse::<u64>()
                            .map_err(|_| anyhow!("invalid seed `{seed}`"))?
                    };
                    let mut rng = seed_value ^ 0x9E37_79B9_7F4A_7C15;
                    let mut next = || {
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        rng
                    };
                    let edges = (records / 6).clamp(1, records.saturating_sub(3));
                    let nodes_total = records - edges;
                    let hosts = (nodes_total * 2 / 5).max(1);
                    let services = (nodes_total * 2 / 5).max(1);
                    let mut host_ids: Vec<String> = Vec::new();
                    let mut service_ids: Vec<String> = Vec::new();
                    let mut binary_ids: Vec<String> = Vec::new();
                    let mut appended_nodes = 0usize;
                    let mut appended_edges = 0usize;
                    for index in 0..nodes_total {
                        let at = base_us.saturating_add(index as i64 * 1_000);
                        let (kind, label, attrs) = if index < hosts {
                            (
                                NodeKind::Host,
                                format!("bench-host-{index:03}"),
                                json!({"role": "host", "index": index, "seed": seed_value, "nonce": next()}),
                            )
                        } else if index < hosts + services {
                            let local = index - hosts;
                            (
                                NodeKind::Service,
                                format!("bench-service-{local:03}"),
                                json!({"role": "service", "port": 8000 + (local as u64 % 1000), "index": local, "seed": seed_value, "nonce": next()}),
                            )
                        } else {
                            let local = index - hosts - services;
                            (
                                NodeKind::Binary,
                                format!("bench-binary-{local:03}"),
                                json!({"role": "binary", "sha256": format!("{:064x}", next()), "index": local, "seed": seed_value}),
                            )
                        };
                        let mut attributes = std::collections::BTreeMap::new();
                        if let Value::Object(map) = attrs {
                            for (key, value) in map {
                                attributes.insert(key, value);
                            }
                        }
                        let parent = if kind == NodeKind::Service && !host_ids.is_empty() {
                            vec![host_ids[index % host_ids.len()].clone()]
                        } else {
                            Vec::new()
                        };
                        let node = runtime
                            .ledger
                            .append_node(NodeDraft {
                                kind,
                                label,
                                attributes,
                                evidence: EvidenceClass::Observed,
                                parents: parent,
                                created_at_us: Some(at),
                            })
                            .map_err(|error| anyhow!(error.to_string()))?;
                        match kind {
                            NodeKind::Host => host_ids.push(node.id),
                            NodeKind::Service => service_ids.push(node.id),
                            NodeKind::Binary => binary_ids.push(node.id),
                            _ => {}
                        }
                        appended_nodes += 1;
                    }
                    let relations = ["observed_on", "derived_from", "listens_on", "links_to"];
                    for index in 0..edges {
                        let at = base_us.saturating_add((nodes_total + index) as i64 * 1_000);
                        let from = binary_ids
                            .get(index % binary_ids.len().max(1))
                            .cloned()
                            .or_else(|| host_ids.first().cloned())
                            .ok_or_else(|| anyhow!("seed could not select edge source"))?;
                        let to = service_ids
                            .get((index * 7 + 3) % service_ids.len().max(1))
                            .cloned()
                            .or_else(|| host_ids.first().cloned())
                            .ok_or_else(|| anyhow!("seed could not select edge target"))?;
                        runtime
                            .ledger
                            .append_edge(EdgeDraft {
                                from,
                                to,
                                relation: relations[index % relations.len()].to_string(),
                                evidence: if index % 3 == 0 {
                                    EvidenceClass::Inferred
                                } else {
                                    EvidenceClass::Observed
                                },
                                created_at_us: Some(at),
                            })
                            .map_err(|error| anyhow!(error.to_string()))?;
                        appended_edges += 1;
                    }
                    let report = json!({
                        "ok": true,
                        "seed": seed,
                        "seed_value": seed_value,
                        "base_us": base_us,
                        "records": appended_nodes + appended_edges,
                        "nodes": appended_nodes,
                        "edges": appended_edges,
                        "hosts": host_ids.len(),
                        "services": service_ids.len(),
                        "binaries": binary_ids.len(),
                        "head": runtime.ledger.head().map_err(|error| anyhow!(error.to_string()))?,
                    });
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        println!("seeded {} record(s): {} host(s), {} service(s), {} binary(ies), {} edge(s)", appended_nodes + appended_edges, host_ids.len(), service_ids.len(), binary_ids.len(), appended_edges);
                        println!("head: {}", report["head"].as_str().unwrap_or(""));
                    }
                }
            }
            Ok(())
        }
        Some(Commands::Proof { command }) => match command {
            ProofCommands::Verify {
                path,
                receipt: receipt_mode,
                public_key,
            } => {
                let raw = std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                let pinned = public_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|key| !key.is_empty());
                let verified =
                    qat_core_lib::ledger::SijillBundle::verify_json(&raw).and_then(|bundle| {
                        match pinned {
                            Some(key) => bundle.verify_with_public_key(key).map(|()| bundle),
                            None => Ok(bundle),
                        }
                    });
                match verified {
                    Ok(bundle) => {
                        if receipt_mode {
                            let mut out = receipt::Receipt::new("QAT · PROOF VERIFY");
                            out.subtitle(
                                "offline Sijill verification · no ledger database touched",
                            );
                            out.divider();
                            out.row("path", path.display().to_string());
                            out.row(
                                "verdict",
                                match pinned {
                                    Some(_) => format!(
                                        "VERIFIED · pinned ledger key · {} record(s)",
                                        bundle.record_count()
                                    ),
                                    None => format!(
                                        "SELF-CONSISTENT ONLY · unpinned · {} record(s)",
                                        bundle.record_count()
                                    ),
                                },
                            );
                            out.row("head", bundle.head().to_string());
                            out.row("bundle hash", bundle.bundle_hash.clone());
                            out.row("ledger key", bundle.ledger_public_key.clone());
                            out.row(
                                "key pin",
                                match pinned {
                                    Some(key) => format!("pinned · {key}"),
                                    None => "NOT PINNED · pass --public-key <hex> for identity"
                                        .to_string(),
                                },
                            );
                            out.divider();
                            out.note(if pinned.is_some() {
                                "trust  bundle signed by the pinned ledger key; freshness/completeness are not proven"
                            } else {
                                "trust  no expected public key was given; the record is unchanged since it was signed, but this does not show who signed it"
                            });
                            println!("{}", out.render());
                        } else {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": true,
                                    "trust": if pinned.is_some() {
                                        "signed by the expected public key; freshness and completeness are not proven"
                                    } else {
                                        "no expected public key was given (--public-key): the record is unchanged since it was signed, but this does not show who signed it"
                                    },
                                    "path": path.display().to_string(),
                                    "head": bundle.head(),
                                    "records": bundle.record_count(),
                                    "ledger_public_key": bundle.ledger_public_key,
                                    "key_pinned": pinned.is_some(),
                                    "pinned_public_key": pinned,
                                }))?
                            );
                        }
                        Ok(())
                    }
                    Err(error) => {
                        if receipt_mode {
                            let mut out = receipt::Receipt::new("QAT · PROOF VERIFY");
                            out.subtitle("offline Sijill verification · FAILED");
                            out.divider();
                            out.row("path", path.display().to_string());
                            out.row("verdict", "REJECTED · the proof did not verify");
                            out.row("error", error.to_string());
                            out.divider();
                            out.note("exit code 1 · the file is not a valid signed Sijill bundle");
                            println!("{}", out.render());
                        } else {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": false,
                                    "path": path.display().to_string(),
                                    "error": error.to_string(),
                                }))?
                            );
                        }
                        Err(anyhow!("sijill verification failed: {error}"))
                    }
                }
            }
            ProofCommands::Redact {
                proof,
                out,
                fields,
                reveal,
            } => {
                let raw = std::fs::read_to_string(&proof)
                    .with_context(|| format!("reading {}", proof.display()))?;
                let document = redact::build_redacted_projection(&raw, &fields, &reveal)
                    .with_context(|| format!("redacting {}", proof.display()))?;
                let pretty = serde_json::to_string_pretty(&document)?;
                if let Some(parent) = out.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .with_context(|| format!("creating {}", parent.display()))?;
                    }
                }
                std::fs::write(&out, format!("{pretty}\n"))
                    .with_context(|| format!("writing {}", out.display()))?;
                let redaction_count = document.redactions.len();
                let revealed = document.openings.len();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "format": redact::FORMAT,
                        "proof": proof.display().to_string(),
                        "out": out.display().to_string(),
                        "redactions": redaction_count,
                        "revealed": revealed,
                        "hidden": redaction_count.saturating_sub(revealed),
                        "head": document.original.head.clone(),
                        "ledger_public_key": document.original.ledger_public_key.clone(),
                        "bundle_hash": document.original.bundle_hash.clone(),
                        "proof_sha256": document.original.proof_sha256.clone(),
                        "notice": redact::NOTICE,
                        "signature_verification": "original-proof-only; the redacted projection is NOT signed",
                        "verify": format!(
                            "qat proof verify-redacted {} --original {}",
                            out.display(),
                            proof.display()
                        ),
                    }))?
                );
                Ok(())
            }
            ProofCommands::VerifyRedacted {
                path,
                original,
                public_key,
            } => {
                let raw = std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                let document: Value = serde_json::from_str(&raw)
                    .with_context(|| format!("parsing redacted projection {}", path.display()))?;
                let original_raw = match &original {
                    Some(original) => Some(
                        std::fs::read_to_string(original)
                            .with_context(|| format!("reading {}", original.display()))?,
                    ),
                    None => None,
                };
                let pinned = public_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|key| !key.is_empty());
                let report =
                    redact::verify_redacted_document(&document, original_raw.as_deref(), pinned);
                println!("{}", serde_json::to_string_pretty(&report)?);
                if report.ok {
                    Ok(())
                } else {
                    Err(anyhow!(
                        "redacted projection verification failed: {} error(s)",
                        report.errors.len()
                    ))
                }
            }
        },
        Some(Commands::Brain { command }) => match command {
            BrainCommands::Decide { input, json: _ } => {
                let decision = execute_brain_decide(&input)?;
                println!("{}", serde_json::to_string(&decision)?);
                let exit_code = decision.verdict.exit_code();
                if exit_code != 0 {
                    // The decision JSON is already on stdout; exit 3 signals a
                    // deny to scripts. main.rs maps errors to exit 1 instead.
                    std::process::exit(exit_code);
                }
                Ok(())
            }
        },
        Some(Commands::Proxy(args)) => {
            let report = proxy::run_proxy(&args)?;
            if report.exit_code != 0 {
                // Transparent proxy: propagate the wrapped server's exit code.
                std::process::exit(report.exit_code);
            }
            Ok(())
        }
        Some(Commands::ProxyHttp(args)) => {
            proxy_http::run_proxy_http(&args)?;
            Ok(())
        }
        Some(Commands::Wrap(args)) => wrap::run_wrap(&args),
        Some(Commands::Demo(args)) => demo::run_demo(&args),
        Some(Commands::Wargame(args)) => wargame::run_wargame(&args),
        Some(Commands::WargameChild(args)) => wargame::run_wargame_child(&args),
        Some(Commands::Dossier(args)) => dossier::run_dossier(&args),
        Some(Commands::Controls(args)) => controls::run_controls(&args),
        Some(Commands::EvidenceRoom { command }) => evidence::run_evidence(&command),
        Some(Commands::Capsule { command }) => match command {
            CapsuleCommands::Export(args) => capsule::run_capsule_export(&args),
            CapsuleCommands::Apply(args) => capsule::run_capsule_apply(&args),
        },
        Some(Commands::Escrow { command }) => match command {
            EscrowCommands::Lock(args) => escrow::run_escrow_lock(&args),
            EscrowCommands::Check(args) => escrow::run_escrow_check(&args),
            EscrowCommands::Status(args) => escrow::run_escrow_status(&args),
            EscrowCommands::Revoke(args) => escrow::run_escrow_revoke(&args),
        },
        Some(Commands::Exec(args)) => exec::run_exec(&args),
        Some(Commands::Aegis(args)) => aegis::run_aegis(args),
        Some(Commands::Approve(args)) => approval::run_approve(args),
        Some(Commands::Anchor(args)) => anchor::run_anchor(&args),
        Some(Commands::AegisHud(args)) => aegis_hud::run_hud(args),
        Some(Commands::Provenance(args)) => provenance::run_provenance(&args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use qat_brain::Verdict;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn scope_mint_parses_repeatable_flags() {
        let cli = Cli::try_parse_from([
            "qat",
            "scope",
            "mint",
            "--cidr",
            "127.0.0.1/32",
            "--cidr",
            "10.0.0.0/8",
            "--domain",
            "localhost",
            "--ttl",
            "1h",
            "--operation",
            "recon",
        ])
        .expect("parse");
        match cli.command {
            Some(Commands::Scope {
                command: ScopeCommands::Mint(args),
            }) => {
                assert_eq!(args.cidrs.len(), 2);
                assert_eq!(args.domains, vec!["localhost"]);
                assert_eq!(args.ttl, "1h");
                assert_eq!(args.operations, vec!["recon"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn brain_decide_parses_input_and_json_flag() {
        let cli = Cli::try_parse_from([
            "qat",
            "brain",
            "decide",
            "--input",
            "fixtures/allow.json",
            "--json",
        ])
        .expect("parse");
        match cli.command {
            Some(Commands::Brain {
                command: BrainCommands::Decide { input, json },
            }) => {
                assert_eq!(input, "fixtures/allow.json");
                assert!(json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn brain_decide_accepts_stdin_marker() {
        let cli = Cli::try_parse_from(["qat", "brain", "decide", "--input", "-"]).expect("parse");
        match cli.command {
            Some(Commands::Brain {
                command: BrainCommands::Decide { input, json },
            }) => {
                assert_eq!(input, "-");
                assert!(!json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    fn brain_fixture(name: &str) -> String {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../qat-brain/fixtures")
            .join(name)
            .display()
            .to_string()
    }

    #[test]
    fn brain_decide_helper_runs_fixtures_and_maps_exit_codes() {
        let allow =
            execute_brain_decide(&brain_fixture("allow.json")).expect("allow fixture decides");
        assert_eq!(allow.verdict, Verdict::Allow);
        assert_eq!(allow.verdict.exit_code(), 0);
        assert_eq!(allow.tier, "T0");
        assert!(allow.hash_is_valid());

        let review = execute_brain_decide(&brain_fixture("review-inferred.json"))
            .expect("review fixture decides");
        assert_eq!(review.verdict, Verdict::Review);
        assert_eq!(review.verdict.exit_code(), 0);

        let deny = execute_brain_decide(&brain_fixture("deny-missing-scope.json"))
            .expect("deny fixture decides");
        assert_eq!(deny.verdict, Verdict::Deny);
        assert_eq!(deny.verdict.exit_code(), 3);
        assert!(deny.reasons[0].starts_with("default-deny:"));
    }

    #[test]
    fn brain_decide_helper_rejects_malformed_and_missing_input() {
        let error = execute_brain_decide(&brain_fixture("does-not-exist.json"))
            .expect_err("missing file must be an error");
        assert!(error.to_string().contains("reading brain decision request"));

        let temp = std::env::temp_dir().join(format!(
            "qat-brain-cli-malformed-{}.json",
            std::process::id()
        ));
        std::fs::write(&temp, "{not json").expect("write malformed fixture");
        let error = execute_brain_decide(&temp.display().to_string())
            .expect_err("malformed JSON must be an error");
        let _ = std::fs::remove_file(&temp);
        assert!(error.to_string().contains("invalid decision request JSON"));
    }

    #[test]
    fn proxy_parses_auto_scope_mcp_alias_and_server_command() {
        let cli = Cli::try_parse_from([
            "qat",
            "proxy",
            "--auto-scope",
            "--mcp",
            "--workspace",
            "work",
            "--proof-out",
            "session.qat-proof",
            "--",
            "python",
            "server.py",
            "--stdio",
        ])
        .expect("parse");
        match cli.command {
            Some(Commands::Proxy(args)) => {
                assert!(args.auto_scope);
                assert!(args.mcp);
                assert_eq!(args.workspace.as_deref(), Some(Path::new("work")));
                assert_eq!(
                    args.proof_out.as_deref(),
                    Some(Path::new("session.qat-proof"))
                );
                assert_eq!(args.command, vec!["python", "server.py", "--stdio"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn proxy_defaults_to_default_deny_and_accepts_scope_grant() {
        let cli = Cli::try_parse_from(["qat", "proxy", "--", "my-server"]).expect("parse");
        match cli.command {
            Some(Commands::Proxy(args)) => {
                assert!(!args.auto_scope);
                assert_eq!(args.command, vec!["my-server"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "qat",
            "proxy",
            "--scope-grant",
            "grant.json",
            "--",
            "my-server",
        ])
        .expect("parse");
        match cli.command {
            Some(Commands::Proxy(args)) => {
                assert_eq!(args.scope_grant.as_deref(), Some(Path::new("grant.json")));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn demo_parses_catch_escape_and_defaults() {
        let cli = Cli::try_parse_from(["qat", "demo", "--catch-escape", "--home", "tmp-home"])
            .expect("parse");
        match cli.command {
            Some(Commands::Demo(args)) => {
                assert!(args.catch_escape);
                assert_eq!(args.home.as_deref(), Some(Path::new("tmp-home")));
                assert!(args.proof_out.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = Cli::try_parse_from(["qat", "demo"]).expect("parse");
        match cli.command {
            Some(Commands::Demo(args)) => assert!(!args.catch_escape),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn wargame_parses_iterations_seed_and_defaults() {
        let cli = Cli::try_parse_from([
            "qat",
            "wargame",
            "--iterations",
            "64",
            "--seed",
            "0x51A71200",
            "--proof-out",
            "x.qat-proof",
            "--json",
        ])
        .expect("parse");
        match cli.command {
            Some(Commands::Wargame(args)) => {
                assert_eq!(args.iterations, 64);
                assert_eq!(args.seed, "0x51A71200");
                assert_eq!(args.proof_out.as_deref(), Some(Path::new("x.qat-proof")));
                assert!(args.json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = Cli::try_parse_from(["qat", "wargame"]).expect("parse");
        match cli.command {
            Some(Commands::Wargame(args)) => {
                assert_eq!(args.iterations, 128);
                assert_eq!(args.seed, "0x51A71200");
                assert!(args.proof_out.is_none());
                assert!(!args.json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn controls_parses_proof_json_and_pin_flags() {
        let cli = Cli::try_parse_from([
            "qat",
            "controls",
            "--proof",
            "session.qat-proof",
            "--json",
            "--html",
            "map.html",
            "--public-key",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ])
        .expect("parse");
        match cli.command {
            Some(Commands::Controls(args)) => {
                assert_eq!(args.proof.as_os_str(), "session.qat-proof");
                assert!(args.json);
                assert_eq!(args.html.as_deref(), Some(Path::new("map.html")));
                assert_eq!(
                    args.public_key.as_deref(),
                    Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn dossier_parses_proof_and_out_flags() {
        let cli = Cli::try_parse_from([
            "qat",
            "dossier",
            "--proof",
            "session.qat-proof",
            "--out",
            "dossier.html",
        ])
        .expect("parse");
        match cli.command {
            Some(Commands::Dossier(args)) => {
                assert_eq!(args.proof.as_os_str(), "session.qat-proof");
                assert_eq!(args.out.as_os_str(), "dossier.html");
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = Cli::try_parse_from(["qat", "dossier", "--proof", "p.qat-proof"]).expect("parse");
        match cli.command {
            Some(Commands::Dossier(args)) => {
                assert_eq!(args.out.as_os_str(), "dist/incident-dossier.html");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn capsule_export_and_apply_parse() {
        let cli = Cli::try_parse_from([
            "qat",
            "capsule",
            "export",
            "--record",
            "abc123",
            "--out",
            "x.capsule",
        ])
        .expect("parse");
        match cli.command {
            Some(Commands::Capsule {
                command: CapsuleCommands::Export(args),
            }) => {
                assert_eq!(args.record, "abc123");
                assert_eq!(args.out.as_os_str(), "x.capsule");
                assert!(args.home.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "qat",
            "capsule",
            "apply",
            "x.capsule",
            "--issuer",
            "aa",
            "--json",
        ])
        .expect("parse");
        match cli.command {
            Some(Commands::Capsule {
                command: CapsuleCommands::Apply(args),
            }) => {
                assert_eq!(args.capsule.as_os_str(), "x.capsule");
                assert_eq!(args.issuer.as_deref(), Some("aa"));
                assert!(args.json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn proof_verify_accepts_receipt_flag_and_defaults_to_json() {
        let cli = Cli::try_parse_from(["qat", "proof", "verify", "x.qat-proof", "--receipt"])
            .expect("parse");
        match cli.command {
            Some(Commands::Proof {
                command:
                    ProofCommands::Verify {
                        path,
                        receipt,
                        public_key: None,
                    },
            }) => {
                assert_eq!(path, PathBuf::from("x.qat-proof"));
                assert!(receipt);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = Cli::try_parse_from(["qat", "proof", "verify", "x.qat-proof"]).expect("parse");
        match cli.command {
            Some(Commands::Proof {
                command: ProofCommands::Verify { receipt, .. },
            }) => assert!(!receipt),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn proof_redact_and_verify_redacted_parse() {
        let cli = Cli::try_parse_from([
            "qat",
            "proof",
            "redact",
            "--proof",
            "in.qat-proof",
            "--out",
            "out.redacted.json",
            "--fields",
            "label,command",
            "--reveal",
            "label",
        ])
        .expect("parse");
        match cli.command {
            Some(Commands::Proof {
                command:
                    ProofCommands::Redact {
                        proof,
                        out,
                        fields,
                        reveal,
                    },
            }) => {
                assert_eq!(proof, PathBuf::from("in.qat-proof"));
                assert_eq!(out, PathBuf::from("out.redacted.json"));
                assert_eq!(fields, vec!["label".to_string(), "command".to_string()]);
                assert_eq!(reveal, vec!["label".to_string()]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "qat",
            "proof",
            "verify-redacted",
            "r.json",
            "--original",
            "o.qat-proof",
            "--public-key",
            "ab",
        ])
        .expect("parse");
        match cli.command {
            Some(Commands::Proof {
                command:
                    ProofCommands::VerifyRedacted {
                        path,
                        original,
                        public_key,
                    },
            }) => {
                assert_eq!(path, PathBuf::from("r.json"));
                assert_eq!(original, Some(PathBuf::from("o.qat-proof")));
                assert_eq!(public_key.as_deref(), Some("ab"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn proof_redact_then_verify_redacted_cli_roundtrip() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../qat-verify-wasm/tests/fixtures/smoke-05-proof.qat-proof");
        let raw = std::fs::read_to_string(&fixture).expect("read fixture");
        let dir = tempfile::tempdir().expect("tempdir");
        let proof = dir.path().join("input.qat-proof");
        let out = dir.path().join("projection.redacted.json");
        std::fs::write(&proof, &raw).expect("write proof");

        let cli = Cli::try_parse_from([
            "qat",
            "proof",
            "redact",
            "--proof",
            proof.to_str().expect("proof path"),
            "--out",
            out.to_str().expect("out path"),
            "--fields",
            "snapshot.records.0.node.label",
            "--reveal",
            "snapshot.records.0.node.label",
        ])
        .expect("parse redact");
        run(cli).expect("redact command runs");

        let document: Value =
            serde_json::from_str(&std::fs::read_to_string(&out).expect("read projection"))
                .expect("parse projection");
        assert_eq!(document["format"], redact::FORMAT);
        assert_eq!(document["openings"].as_array().map(Vec::len), Some(2));
        assert_eq!(
            document["projection"]["snapshot"]["records"][0]["node"]["label"]
                .get(redact::MARKER_KEY)
                .is_some(),
            true
        );

        let key = document["original"]["ledger_public_key"]
            .as_str()
            .expect("ledger key")
            .to_string();
        let verify_cli = Cli::try_parse_from([
            "qat",
            "proof",
            "verify-redacted",
            out.to_str().expect("out path"),
            "--original",
            proof.to_str().expect("proof path"),
            "--public-key",
            &key,
        ])
        .expect("parse verify-redacted");
        run(verify_cli).expect("verify-redacted command runs");

        // Without --original, or without a pinned ledger key, the result is
        // not a pass.
        let report = redact::verify_redacted_document(&document, None, None);
        assert!(!report.ok);
        assert_eq!(report.verdict, "rejected");
        assert!(!report.anchored);
        let unpinned = redact::verify_redacted_document(&document, Some(&raw), None);
        assert!(!unpinned.ok);
        assert!(!unpinned.anchored);
    }

    #[test]
    fn wsl_status_requires_a_confirmed_install() {
        let missing = classify_wsl_status(
            1,
            "The Windows Subsystem for Linux is not installed. You can install by running 'wsl.exe --install'.",
        );
        assert_eq!(missing["state"], "unavailable");

        let disabled = classify_wsl_status(
            1,
            "The Windows Subsystem for Linux optional component is not enabled.",
        );
        assert_eq!(disabled["state"], "unavailable");

        let stub = classify_wsl_status(0, "Usage: wsl.exe [Argument]");
        assert_eq!(stub["state"], "unavailable");

        let present = classify_wsl_status(0, "Default Distribution: Ubuntu\nDefault Version: 2");
        assert_eq!(present["state"], "available");

        let localized = classify_wsl_status(0, "Varsayılan Dağıtım: Ubuntu\nVarsayılan Sürüm: 2");
        assert_eq!(localized["state"], "available");
    }
}
