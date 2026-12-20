//! Host-neutral BPF-LSM policy model and compiler.
//!
//! This module is deliberately independent of any kernel/toolchain type: it
//! compiles on Windows, macOS and Linux and produces an immutable, content
//! addressed policy that the eBPF C generator ([`crate::codegen`]), the
//! advisory evaluator ([`crate::evaluator`]) and the Linux-only aya loader
//! ([`crate::linux`]) all consume.
//!
//! # Canonical identity
//!
//! [`BpfLsmPolicy::compile`] normalises the rules (lower-case syscall and
//! SHA-256, `/` separators in path prefixes), validates every field, sorts the
//! rules into a canonical order and hashes the deterministic JSON preimage
//! with SHA-256. The resulting lowercase hex digest is stored in
//! `policy_id`; recompiling a compiled policy is idempotent and a mismatching
//! `policy_id` is rejected instead of being silently overwritten.
//!
//! The preimage intentionally excludes `policy_id` itself and contains
//! `version`, `revision`, `rules`, `created_at_us` and `expires_at_us`.
//!
//! # Attribution
//!
//! The hook/action vocabulary follows the Aegis-BPF policy model
//! (Apache-2.0, `NOTICE` preserved in the repository provenance). The code is
//! a clean-room Rust implementation for PROJECT QAT.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// The only BPF-LSM policy schema version this crate compiles.
pub const SUPPORTED_POLICY_VERSION: u32 = 1;
/// Stable wire/schema identifier embedded in ledger and bus payloads.
pub const POLICY_SCHEMA_VERSION: &str = "qat.ring0.policy/1";
/// Upper bound on rules in a single policy (bounded compilation and analysis).
pub const MAX_RULES: usize = 4096;
/// Maximum rule id length.
pub const MAX_RULE_ID_LEN: usize = 96;
/// Maximum process-name selector length.
pub const MAX_PROCESS_LEN: usize = 255;
/// Maximum path-prefix selector length.
pub const MAX_PATH_PREFIX_LEN: usize = 1024;

/// Errors produced while validating or compiling a BPF-LSM policy.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// `version` was not [`SUPPORTED_POLICY_VERSION`].
    #[error("unsupported policy version {0}; expected {SUPPORTED_POLICY_VERSION}")]
    UnsupportedVersion(u32),
    /// A policy revision of zero is meaningless and rejected.
    #[error("policy revision must be >= 1")]
    InvalidRevision,
    /// A policy without rules would enforce nothing.
    #[error("policy must contain at least one rule")]
    EmptyPolicy,
    /// Too many rules to compile deterministically.
    #[error("policy has {0} rules; maximum is {MAX_RULES}")]
    TooManyRules(usize),
    /// Rule id was empty after trimming or longer than [`MAX_RULE_ID_LEN`].
    #[error(
        "invalid rule id `{0}`: must be 1..={MAX_RULE_ID_LEN} ASCII [A-Za-z0-9._:-] characters"
    )]
    InvalidRuleId(String),
    /// Two rules share a rule id.
    #[error("duplicate rule id `{0}`")]
    DuplicateRuleId(String),
    /// The syscall does not belong to the selected LSM hook.
    #[error(
        "syscall `{syscall}` is not valid for LSM hook `{hook}` (expected one of {expected:?})"
    )]
    SyscallHookMismatch {
        /// Hook the rule targets.
        hook: LsmHook,
        /// Rejected syscall string.
        syscall: String,
        /// Syscalls accepted for that hook.
        expected: Vec<&'static str>,
    },
    /// Process selector was empty, too long or contained unsafe characters.
    #[error("invalid process selector: {0}")]
    InvalidProcess(String),
    /// Path-prefix selector was empty, too long or contained an unsafe character.
    #[error("invalid path prefix: {0}")]
    InvalidPathPrefix(String),
    /// `binary_sha256` was not a 64-character hexadecimal digest.
    #[error("invalid binary SHA-256 `{0}`: expected 64 hexadecimal characters")]
    InvalidBinarySha256(String),
    /// Timestamp ordering was impossible (`expires_at_us <= created_at_us`).
    #[error("invalid policy timestamp: {0}")]
    InvalidTimestamp(String),
    /// A non-empty `policy_id` was not a SHA-256 hex digest.
    #[error("invalid policy id `{0}`: expected 64 lowercase hexadecimal characters")]
    InvalidPolicyId(String),
    /// The supplied `policy_id` does not match the content digest.
    #[error("policy id mismatch: field is `{actual}` but content hashes to `{expected}`")]
    PolicyIdMismatch {
        /// Digest found in the policy.
        actual: String,
        /// Digest recomputed from the canonical preimage.
        expected: String,
    },
    /// Deterministic JSON serialisation unexpectedly failed.
    #[error("policy serialization failed: {0}")]
    Serialization(String),
}

/// Linux LSM hooks that QAT can enforce through `BPF_PROG_TYPE_LSM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LsmHook {
    /// File open (`lsm/file_open`).
    FileOpen,
    /// Outbound socket connect (`lsm/socket_connect`).
    SocketConnect,
    /// Binary execution checkpoint (`lsm/bprm_check_security`).
    BprmCheck,
    /// Signal delivery / process termination (`lsm/task_kill`).
    TaskKill,
}

impl LsmHook {
    /// Every hook in the canonical (index / codegen / map) order.
    pub const ALL: [LsmHook; 4] = [
        LsmHook::FileOpen,
        LsmHook::SocketConnect,
        LsmHook::BprmCheck,
        LsmHook::TaskKill,
    ];

    /// Stable lowercase name used in JSON, ledger attributes and rule linters.
    pub const fn as_str(self) -> &'static str {
        match self {
            LsmHook::FileOpen => "file_open",
            LsmHook::SocketConnect => "socket_connect",
            LsmHook::BprmCheck => "bprm_check",
            LsmHook::TaskKill => "task_kill",
        }
    }

    /// Kernel BTF hook name (`bpf_lsm_<name>` is looked up by the Linux loader).
    pub const fn btf_name(self) -> &'static str {
        match self {
            LsmHook::FileOpen => "file_open",
            LsmHook::SocketConnect => "socket_connect",
            LsmHook::BprmCheck => "bprm_check_security",
            LsmHook::TaskKill => "task_kill",
        }
    }

    /// ELF section name for the generated BPF-LSM program.
    pub const fn section(self) -> &'static str {
        match self {
            LsmHook::FileOpen => "lsm/file_open",
            LsmHook::SocketConnect => "lsm/socket_connect",
            LsmHook::BprmCheck => "lsm/bprm_check_security",
            LsmHook::TaskKill => "lsm/task_kill",
        }
    }

    /// Name of the generated BPF program function (and the ELF symbol aya
    /// resolves with `Ebpf::program_mut`).
    pub const fn program_name(self) -> &'static str {
        match self {
            LsmHook::FileOpen => "qat_lsm_file_open",
            LsmHook::SocketConnect => "qat_lsm_socket_connect",
            LsmHook::BprmCheck => "qat_lsm_bprm_check",
            LsmHook::TaskKill => "qat_lsm_task_kill",
        }
    }

    /// Syscalls that reach this hook. A rule's `syscall` must be one of these
    /// so that the policy language cannot claim an unrelated syscall is
    /// enforced by a hook that never sees it.
    pub const fn syscalls(self) -> &'static [&'static str] {
        match self {
            LsmHook::FileOpen => &["openat", "open", "openat2", "creat"],
            LsmHook::SocketConnect => &["connect"],
            LsmHook::BprmCheck => &["execve", "execveat"],
            LsmHook::TaskKill => &["kill", "tkill", "tgkill"],
        }
    }

    /// Default syscall used by [`BpfRule::new`].
    pub const fn default_syscall(self) -> &'static str {
        match self {
            LsmHook::FileOpen => "openat",
            LsmHook::SocketConnect => "connect",
            LsmHook::BprmCheck => "execve",
            LsmHook::TaskKill => "kill",
        }
    }

    /// Numeric index used by the compiled BPF map (0..=3).
    pub const fn index(self) -> u32 {
        match self {
            LsmHook::FileOpen => 0,
            LsmHook::SocketConnect => 1,
            LsmHook::BprmCheck => 2,
            LsmHook::TaskKill => 3,
        }
    }

    /// Conventional daemon name for the hook, used in human-readable output.
    pub const fn label(self) -> &'static str {
        match self {
            LsmHook::FileOpen => "file open",
            LsmHook::SocketConnect => "socket connect",
            LsmHook::BprmCheck => "binary execution",
            LsmHook::TaskKill => "signal delivery",
        }
    }

    /// Parse a hook from its canonical name, BTF name, section or syscall
    /// family alias. Matching is ASCII case-insensitive.
    pub fn from_name(name: &str) -> Option<Self> {
        let normalised = name.trim().to_ascii_lowercase();
        match normalised.as_str() {
            "file_open" | "file-open" | "open" | "lsm/file_open" => Some(LsmHook::FileOpen),
            "socket_connect" | "socket-connect" | "connect" | "lsm/socket_connect" => {
                Some(LsmHook::SocketConnect)
            }
            "bprm_check"
            | "bprm-check"
            | "bprm_check_security"
            | "exec"
            | "execve"
            | "lsm/bprm_check_security" => Some(LsmHook::BprmCheck),
            "task_kill" | "task-kill" | "kill" | "lsm/task_kill" => Some(LsmHook::TaskKill),
            _ => None,
        }
    }
}

impl fmt::Display for LsmHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Action taken for a matching rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BpfAction {
    /// Return `-EPERM` from the LSM hook (deny).
    DenyEperm,
    /// Emit an audit event and let the kernel operation proceed.
    Audit,
}

impl BpfAction {
    /// Both actions in canonical order.
    pub const ALL: [BpfAction; 2] = [BpfAction::Audit, BpfAction::DenyEperm];

    /// Stable lowercase wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            BpfAction::DenyEperm => "deny_eperm",
            BpfAction::Audit => "audit",
        }
    }

    /// Parse an action name. Accepts a few natural aliases used by operators.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "deny_eperm" | "deny-eperm" | "deny" | "eperm" | "block" => Some(BpfAction::DenyEperm),
            "audit" | "audit_only" | "allow_audit" => Some(BpfAction::Audit),
            _ => None,
        }
    }
}

impl fmt::Display for BpfAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single BPF-LSM rule: which hook, which syscall, what action and the
/// optional selectors that narrow the rule.
///
/// Selectors are conjunctive: every `Some` selector must match the request for
/// the rule to apply. `None` means "no restriction on this dimension".
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BpfRule {
    /// Stable identifier, unique within a policy (`[A-Za-z0-9._:-]`).
    pub id: String,
    /// Hook the rule attaches to.
    pub hook: LsmHook,
    /// Syscall expected to reach the hook (validated against the hook).
    pub syscall: String,
    /// What the kernel/host should do when the rule matches.
    pub action: BpfAction,
    /// Exact process name selector (ASCII case-insensitive on Windows).
    pub process: Option<String>,
    /// Path prefix selector, normalised to `/` separators.
    pub path_prefix: Option<String>,
    /// Lowercase hex SHA-256 of the executable image.
    pub binary_sha256: Option<String>,
}

impl BpfRule {
    /// Create a rule for `hook` with the hook's default syscall and no
    /// selectors (`syscall(...)` may replace the default).
    pub fn new(id: impl Into<String>, hook: LsmHook, action: BpfAction) -> Self {
        Self {
            id: id.into(),
            hook,
            syscall: hook.default_syscall().to_string(),
            action,
            process: None,
            path_prefix: None,
            binary_sha256: None,
        }
    }

    /// Replace the syscall string.
    pub fn syscall(mut self, syscall: impl Into<String>) -> Self {
        self.syscall = syscall.into();
        self
    }

    /// Restrict the rule to an exact process name.
    pub fn process(mut self, process: impl Into<String>) -> Self {
        self.process = Some(process.into());
        self
    }

    /// Restrict the rule to paths under `prefix`.
    pub fn path_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.path_prefix = Some(prefix.into());
        self
    }

    /// Restrict the rule to one executable SHA-256.
    pub fn binary_sha256(mut self, digest: impl Into<String>) -> Self {
        self.binary_sha256 = Some(digest.into());
        self
    }

    /// Human-readable selector summary used in codegen comments and events.
    pub fn selector_summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(process) = &self.process {
            parts.push(format!("process={process}"));
        }
        if let Some(prefix) = &self.path_prefix {
            parts.push(format!("path_prefix={prefix}"));
        }
        if let Some(sha) = &self.binary_sha256 {
            parts.push(format!("binary_sha256={sha}"));
        }
        if parts.is_empty() {
            "any".to_string()
        } else {
            parts.join(", ")
        }
    }

    fn normalise(&mut self) {
        self.id = self.id.trim().to_string();
        self.syscall = self.syscall.trim().to_ascii_lowercase();
        if let Some(process) = &self.process {
            self.process = Some(process.trim().to_string());
        }
        if let Some(prefix) = &self.path_prefix {
            self.path_prefix = Some(prefix.trim().replace('\\', "/"));
        }
        if let Some(sha) = &self.binary_sha256 {
            let cleaned = sha.trim().to_ascii_lowercase();
            let cleaned = cleaned
                .strip_prefix("sha256:")
                .unwrap_or(&cleaned)
                .to_string();
            self.binary_sha256 = Some(cleaned);
        }
    }

    fn validate(&self) -> Result<(), PolicyError> {
        if self.id.is_empty()
            || self.id.len() > MAX_RULE_ID_LEN
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        {
            return Err(PolicyError::InvalidRuleId(self.id.clone()));
        }
        if !self
            .hook
            .syscalls()
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(&self.syscall))
        {
            return Err(PolicyError::SyscallHookMismatch {
                hook: self.hook,
                syscall: self.syscall.clone(),
                expected: self.hook.syscalls().to_vec(),
            });
        }
        if let Some(process) = &self.process {
            if process.is_empty()
                || process.len() > MAX_PROCESS_LEN
                || process
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '/' | '\\' | '*' | '?' | '\0'))
            {
                return Err(PolicyError::InvalidProcess(process.clone()));
            }
        }
        if let Some(prefix) = &self.path_prefix {
            if prefix.is_empty()
                || prefix.len() > MAX_PATH_PREFIX_LEN
                || prefix.chars().any(|c| c.is_control() || c == '\0')
            {
                return Err(PolicyError::InvalidPathPrefix(prefix.clone()));
            }
            if !is_absolute_path_prefix(prefix) {
                return Err(PolicyError::InvalidPathPrefix(format!(
                    "{prefix} (must be an absolute POSIX path or a Windows drive path)"
                )));
            }
        }
        if let Some(sha) = &self.binary_sha256 {
            if !is_sha256_hex(sha) {
                return Err(PolicyError::InvalidBinarySha256(sha.clone()));
            }
        }
        Ok(())
    }
}

/// A compiled, content-addressed BPF-LSM policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpfLsmPolicy {
    /// Lowercase hex SHA-256 of the canonical preimage (set by [`compile`](Self::compile)).
    pub policy_id: String,
    /// Policy schema version, currently [`SUPPORTED_POLICY_VERSION`].
    pub version: u32,
    /// Monotonic revision; part of the content hash.
    pub revision: u64,
    /// Rules in canonical order after compilation.
    pub rules: Vec<BpfRule>,
    /// Creation timestamp in Unix microseconds (`0` = deterministic template).
    pub created_at_us: i64,
    /// Optional expiry in Unix microseconds.
    pub expires_at_us: Option<i64>,
}

#[derive(Serialize)]
struct PolicyPreimage<'a> {
    version: u32,
    revision: u64,
    rules: &'a [BpfRule],
    created_at_us: i64,
    expires_at_us: Option<i64>,
}

/// Compute the lowercase hex SHA-256 of an arbitrary byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// True when `value` is exactly 64 lowercase hexadecimal characters.
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// True for POSIX absolute paths and Windows drive-qualified paths (`C:/...`).
///
/// The policy language is host-neutral: a policy compiled on Windows may use
/// a Windows path prefix, while the eBPF renderer only consumes the hook-level
/// action aggregate (LSM path matching is selector-level evaluator work).
pub fn is_absolute_path_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.first() == Some(&b'/') {
        return true;
    }
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

impl BpfLsmPolicy {
    /// Construct an uncompiled policy. Call [`compile`](Self::compile) before
    /// evaluating, rendering or emitting it.
    pub fn new(
        rules: Vec<BpfRule>,
        revision: u64,
        created_at_us: i64,
        expires_at_us: Option<i64>,
    ) -> Self {
        Self {
            policy_id: String::new(),
            version: SUPPORTED_POLICY_VERSION,
            revision,
            rules,
            created_at_us,
            expires_at_us,
        }
    }

    /// Parse and compile a policy from JSON.
    pub fn from_json(json: &str) -> Result<Self, PolicyError> {
        let policy: Self = serde_json::from_str(json)
            .map_err(|error| PolicyError::Serialization(error.to_string()))?;
        policy.compile()
    }

    /// Serialize a compiled policy as pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, PolicyError> {
        let compiled = self.compile()?;
        serde_json::to_string_pretty(&compiled)
            .map_err(|error| PolicyError::Serialization(error.to_string()))
    }

    /// Canonical deterministic JSON preimage (without `policy_id`). The rules
    /// are sorted so insertion order never changes the digest.
    pub fn canonical_json(&self) -> Result<String, PolicyError> {
        let mut rules = self.rules.clone();
        rules.sort();
        let preimage = PolicyPreimage {
            version: self.version,
            revision: self.revision,
            rules: &rules,
            created_at_us: self.created_at_us,
            expires_at_us: self.expires_at_us,
        };
        serde_json::to_string(&preimage)
            .map_err(|error| PolicyError::Serialization(error.to_string()))
    }

    /// Recompute the content digest without relying on the stored `policy_id`.
    pub fn computed_policy_id(&self) -> Result<String, PolicyError> {
        Ok(sha256_hex(self.canonical_json()?.as_bytes()))
    }

    /// True when the stored `policy_id` equals the recomputed content digest.
    pub fn verify_policy_id(&self) -> bool {
        !self.policy_id.is_empty()
            && self
                .computed_policy_id()
                .map(|id| id == self.policy_id)
                .unwrap_or(false)
    }

    /// Normalise the policy in place (rules only; metadata is untouched).
    pub fn normalise(&mut self) {
        for rule in &mut self.rules {
            rule.normalise();
        }
    }

    /// Validate structure, timestamps, rules and rule ids. Does not verify the
    /// content hash (use [`verify_policy_id`](Self::verify_policy_id) or
    /// [`compile`](Self::compile)).
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.version != SUPPORTED_POLICY_VERSION {
            return Err(PolicyError::UnsupportedVersion(self.version));
        }
        if self.revision == 0 {
            return Err(PolicyError::InvalidRevision);
        }
        if self.created_at_us < 0 {
            return Err(PolicyError::InvalidTimestamp(
                "created_at_us must be >= 0".to_string(),
            ));
        }
        if let Some(expires_at_us) = self.expires_at_us {
            if expires_at_us <= self.created_at_us {
                return Err(PolicyError::InvalidTimestamp(
                    "expires_at_us must be greater than created_at_us".to_string(),
                ));
            }
        }
        if self.rules.is_empty() {
            return Err(PolicyError::EmptyPolicy);
        }
        if self.rules.len() > MAX_RULES {
            return Err(PolicyError::TooManyRules(self.rules.len()));
        }
        if !self.policy_id.is_empty() && !is_sha256_hex(&self.policy_id) {
            return Err(PolicyError::InvalidPolicyId(self.policy_id.clone()));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for rule in &self.rules {
            rule.validate()?;
            if !seen.insert(rule.id.as_str()) {
                return Err(PolicyError::DuplicateRuleId(rule.id.clone()));
            }
        }
        Ok(())
    }

    /// Validate, normalise, canonically sort and hash the policy.
    ///
    /// Returns a new compiled value. An existing `policy_id` is verified
    /// against the recomputed digest; a mismatch is an error.
    pub fn compile(&self) -> Result<Self, PolicyError> {
        let mut compiled = self.clone();
        compiled.normalise();
        compiled.validate()?;
        compiled.rules.sort();
        let digest = compiled.computed_policy_id()?;
        if !self.policy_id.is_empty() && self.policy_id != digest {
            return Err(PolicyError::PolicyIdMismatch {
                actual: self.policy_id.clone(),
                expected: digest,
            });
        }
        compiled.policy_id = digest;
        Ok(compiled)
    }

    /// True when the policy is expired at `now_us` (boundary is exclusive).
    pub fn is_expired(&self, now_us: i64) -> bool {
        self.expires_at_us
            .map(|expires| now_us >= expires)
            .unwrap_or(false)
    }

    /// True when `now_us` is inside `[created_at_us, expires_at_us)`.
    pub fn is_active(&self, now_us: i64) -> bool {
        now_us >= self.created_at_us && !self.is_expired(now_us)
    }

    /// Hooks that have at least one rule, in canonical hook order.
    pub fn configured_hooks(&self) -> Vec<LsmHook> {
        LsmHook::ALL
            .iter()
            .copied()
            .filter(|hook| self.rules.iter().any(|rule| rule.hook == *hook))
            .collect()
    }

    /// Most restrictive action for a hook across all of its rules:
    /// `DenyEperm` wins over `Audit`; `None` means the hook has no rule.
    ///
    /// The generated eBPF program enforces this hook-level aggregate; the
    /// selector-level view is available through [`crate::PolicyEvaluator`].
    pub fn effective_action(&self, hook: LsmHook) -> Option<BpfAction> {
        let mut audit = false;
        for rule in &self.rules {
            if rule.hook != hook {
                continue;
            }
            match rule.action {
                BpfAction::DenyEperm => return Some(BpfAction::DenyEperm),
                BpfAction::Audit => audit = true,
            }
        }
        audit.then_some(BpfAction::Audit)
    }

    /// A short human label (`bpf-lsm-policy:<12 hex>`).
    pub fn short_label(&self) -> String {
        let prefix: String = self.policy_id.chars().take(12).collect();
        format!("bpf-lsm-policy:{prefix}")
    }

    /// Deterministic containment policy for a crashed/untrusted binary.
    ///
    /// The policy denies the four hooks for the binary's process identity:
    /// file open, binary execution, socket connect and signal delivery. An
    /// empty `process` or `path_prefix` omits that selector. `binary_sha256`
    /// is required and must be a 64-character hex digest.
    ///
    /// The returned policy uses `created_at_us = 0` so that repeated calls
    /// for the same inputs yield the same `policy_id`; callers that need
    /// wall-clock validity windows should set the timestamps and recompile.
    pub fn for_binary(
        binary_sha256: &str,
        process: &str,
        path_prefix: &str,
    ) -> Result<Self, PolicyError> {
        let process = process.trim();
        let path_prefix = path_prefix.trim();
        let mut file_open =
            BpfRule::new("crash-file-open", LsmHook::FileOpen, BpfAction::DenyEperm)
                .syscall("openat")
                .binary_sha256(binary_sha256);
        if !process.is_empty() {
            file_open = file_open.process(process);
        }
        if !path_prefix.is_empty() {
            file_open = file_open.path_prefix(path_prefix);
        }
        let mut bprm = BpfRule::new("crash-bprm-check", LsmHook::BprmCheck, BpfAction::DenyEperm)
            .syscall("execve")
            .binary_sha256(binary_sha256);
        let mut connect = BpfRule::new(
            "crash-socket-connect",
            LsmHook::SocketConnect,
            BpfAction::DenyEperm,
        )
        .syscall("connect");
        let mut kill = BpfRule::new("crash-task-kill", LsmHook::TaskKill, BpfAction::DenyEperm)
            .syscall("kill");
        if !process.is_empty() {
            bprm = bprm.process(process);
            connect = connect.process(process);
            kill = kill.process(process);
        }
        let rules = vec![file_open, bprm, connect, kill];
        Self::new(rules, 1, 0, None).compile()
    }
}

/// Free-function form of [`BpfLsmPolicy::for_binary`].
pub fn policy_for_binary(
    binary_sha256: &str,
    process: &str,
    path_prefix: &str,
) -> Result<BpfLsmPolicy, PolicyError> {
    BpfLsmPolicy::for_binary(binary_sha256, process, path_prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample_rules() -> Vec<BpfRule> {
        vec![
            BpfRule::new("deny-open", LsmHook::FileOpen, BpfAction::DenyEperm)
                .path_prefix("/etc/shadow")
                .process("curl"),
            BpfRule::new("audit-connect", LsmHook::SocketConnect, BpfAction::Audit)
                .process("curl")
                .binary_sha256(SHA),
        ]
    }

    #[test]
    fn compile_is_deterministic_and_order_independent() {
        let a = BpfLsmPolicy::new(sample_rules(), 7, 1_000, Some(9_000))
            .compile()
            .expect("compiles");
        let mut reversed = sample_rules();
        reversed.reverse();
        let b = BpfLsmPolicy::new(reversed, 7, 1_000, Some(9_000))
            .compile()
            .expect("compiles");
        assert_eq!(a.policy_id, b.policy_id);
        assert_eq!(a.rules, b.rules);
        assert_eq!(a.policy_id.len(), 64);
        assert!(is_sha256_hex(&a.policy_id));
        assert!(a.verify_policy_id());
        // Recompiling an already compiled policy is idempotent.
        let again = a.compile().expect("recompile");
        assert_eq!(again, a);

        // Changing the revision changes the content digest. Clearing the
        // content id marks the change as intentional; leaving the stale id
        // would be rejected as a tampered policy.
        let mut other = a.clone();
        other.revision = 8;
        other.policy_id.clear();
        let other = other.compile().expect("revision recompiles");
        assert_ne!(other.policy_id, a.policy_id);
    }

    #[test]
    fn compile_normalises_selectors() {
        let rule = BpfRule::new("deny-open", LsmHook::FileOpen, BpfAction::DenyEperm)
            .syscall("OPENAT")
            .path_prefix(" C:\\Windows\\System32 ")
            .binary_sha256(format!("sha256:{}", SHA.to_ascii_uppercase()));
        let compiled = BpfLsmPolicy::new(vec![rule], 1, 0, None)
            .compile()
            .expect("compiles");
        let rule = &compiled.rules[0];
        assert_eq!(rule.syscall, "openat");
        assert_eq!(rule.path_prefix.as_deref(), Some("C:/Windows/System32"));
        assert_eq!(rule.binary_sha256.as_deref(), Some(SHA));
    }

    #[test]
    fn validation_rejects_bad_policies() {
        let rule = BpfRule::new("r1", LsmHook::FileOpen, BpfAction::DenyEperm);
        let mut policy = BpfLsmPolicy::new(vec![rule.clone()], 1, 0, None);
        policy.version = 2;
        assert!(matches!(
            policy.compile(),
            Err(PolicyError::UnsupportedVersion(2))
        ));

        let policy = BpfLsmPolicy::new(Vec::new(), 1, 0, None);
        assert_eq!(policy.compile(), Err(PolicyError::EmptyPolicy));

        let policy = BpfLsmPolicy::new(vec![rule.clone()], 0, 0, None);
        assert_eq!(policy.compile(), Err(PolicyError::InvalidRevision));

        let policy = BpfLsmPolicy::new(vec![rule.clone(), rule.clone()], 1, 0, None);
        assert_eq!(
            policy.compile(),
            Err(PolicyError::DuplicateRuleId("r1".to_string()))
        );

        let wrong_hook =
            BpfRule::new("r2", LsmHook::TaskKill, BpfAction::DenyEperm).syscall("connect");
        let policy = BpfLsmPolicy::new(vec![wrong_hook], 1, 0, None);
        assert!(matches!(
            policy.compile(),
            Err(PolicyError::SyscallHookMismatch { .. })
        ));

        let bad_sha = BpfRule::new("r3", LsmHook::FileOpen, BpfAction::DenyEperm)
            .binary_sha256("not-a-digest");
        let policy = BpfLsmPolicy::new(vec![bad_sha], 1, 0, None);
        assert!(matches!(
            policy.compile(),
            Err(PolicyError::InvalidBinarySha256(_))
        ));

        let relative = BpfRule::new("r4", LsmHook::FileOpen, BpfAction::DenyEperm)
            .path_prefix("relative/path");
        let policy = BpfLsmPolicy::new(vec![relative], 1, 0, None);
        assert!(matches!(
            policy.compile(),
            Err(PolicyError::InvalidPathPrefix(_))
        ));

        let policy = BpfLsmPolicy::new(vec![rule], 1, 100, Some(100));
        assert!(matches!(
            policy.compile(),
            Err(PolicyError::InvalidTimestamp(_))
        ));
    }

    #[test]
    fn tampered_policy_id_is_rejected() {
        let mut compiled = BpfLsmPolicy::new(sample_rules(), 1, 0, None)
            .compile()
            .expect("compiles");
        compiled.policy_id = "0".repeat(64);
        assert!(matches!(
            compiled.compile(),
            Err(PolicyError::PolicyIdMismatch { .. })
        ));
        assert!(!compiled.verify_policy_id());
    }

    #[test]
    fn json_round_trip_preserves_identity() {
        let compiled = BpfLsmPolicy::new(sample_rules(), 3, 42, Some(4_000))
            .compile()
            .expect("compiles");
        let json = compiled.to_json_pretty().expect("json");
        let decoded = BpfLsmPolicy::from_json(&json).expect("decodes");
        assert_eq!(decoded.policy_id, compiled.policy_id);
        assert_eq!(decoded, compiled);
        assert!(decoded.verify_policy_id());
    }

    #[test]
    fn for_binary_is_deterministic_and_binds_selectors() {
        let a = policy_for_binary(SHA, "fuzz-target", "/tmp/fuzz/").expect("policy");
        let b = BpfLsmPolicy::for_binary(SHA, "fuzz-target", "/tmp/fuzz/").expect("policy");
        assert_eq!(a.policy_id, b.policy_id);
        assert_eq!(a.configured_hooks(), LsmHook::ALL.to_vec());
        assert_eq!(
            a.effective_action(LsmHook::FileOpen),
            Some(BpfAction::DenyEperm)
        );
        assert_eq!(a.rules.len(), 4);
        let open = a
            .rules
            .iter()
            .find(|r| r.hook == LsmHook::FileOpen)
            .unwrap();
        assert_eq!(open.process.as_deref(), Some("fuzz-target"));
        assert_eq!(open.path_prefix.as_deref(), Some("/tmp/fuzz/"));
        assert_eq!(open.binary_sha256.as_deref(), Some(SHA));

        let other = policy_for_binary(SHA, "fuzz-target", "/tmp/other/").expect("policy");
        assert_ne!(a.policy_id, other.policy_id);
        assert!(policy_for_binary("bad", "fuzz-target", "/tmp/").is_err());
    }

    #[test]
    fn timestamp_activity_window() {
        let policy = BpfLsmPolicy::new(sample_rules(), 1, 100, Some(200))
            .compile()
            .expect("compiles");
        assert!(!policy.is_active(99));
        assert!(policy.is_active(100));
        assert!(policy.is_active(199));
        assert!(!policy.is_active(200));
        assert!(policy.is_expired(200));
        let no_expiry = BpfLsmPolicy::new(sample_rules(), 1, 0, None)
            .compile()
            .expect("compiles");
        assert!(no_expiry.is_active(i64::MAX));
    }
}
