//! The confinement policy and its derivation from the gate's scope grant.
//!
//! [`SandboxPolicy::derive`] takes exactly the inputs the proxy gate decides
//! with — the canonical workspace root and the `ScopeRequest`
//! (`allowed_operations`, `allowed_domains`, `allowed_cidrs`) — so the kernel
//! policy and the gate cannot be configured separately.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::SandboxError;

/// Schema identifier of a [`SandboxPolicy`].
pub const POLICY_SCHEMA: &str = "qat.sandbox.policy/1";

/// TCP ports a confined server may use when the scope grants a non-loopback
/// IP or CIDR but names no port: DNS, HTTP, HTTPS.
pub const DEFAULT_EGRESS_PORTS: [u16; 3] = [53, 80, 443];

/// The scope grant the gate uses, as plain data.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantScope {
    /// `allowed_operations` (`read`, `list`, `recon`, `write`, `execute`, `*`, `mcp:read`, ...).
    pub allowed_operations: Vec<String>,
    /// `allowed_domains`.
    pub allowed_domains: Vec<String>,
    /// `allowed_cidrs`.
    pub allowed_cidrs: Vec<String>,
}

/// Access granted on a path subtree.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PathRule {
    /// Absolute path (canonical when it exists).
    pub path: PathBuf,
    /// Read file contents and list directories.
    pub read: bool,
    /// Create, write, truncate, rename and delete.
    pub write: bool,
    /// Map or execute files.
    pub execute: bool,
}

/// TCP ports granted for one destination set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PortRule {
    /// Destination: `loopback` or a CIDR/IP string from the scope.
    pub destination: String,
    /// Allowed remote ports for `connect` (and local ports for `bind`).
    pub ports: Vec<u16>,
}

/// What the operating system enforces on the confined server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    /// [`POLICY_SCHEMA`].
    pub schema: String,
    /// Canonical workspace root.
    pub workspace: PathBuf,
    /// Path rules (workspace plus the runtime paths the server needs to start).
    pub paths: Vec<PathRule>,
    /// Allow TCP to loopback addresses on any port (the gate's auto-scope
    /// grants `localhost`, `127.0.0.1/32` and `::1/128`).
    pub loopback_tcp: bool,
    /// Non-loopback destinations and their ports.
    pub egress: Vec<PortRule>,
    /// Allow creating new processes (`execute` or `*` in the scope).
    pub allow_process_create: bool,
    /// Statements of what this policy cannot express, for the ledger.
    pub limitations: Vec<String>,
    /// Paths the confined child must not read, even when a parent directory
    /// is granted. The QAT home is always listed when it can be resolved.
    #[serde(default)]
    pub hidden_paths: Vec<PathBuf>,
}

/// Directory that holds the ledger signing key and other QAT state.
/// `QAT_HOME` wins; otherwise `~/.qat` (`%USERPROFILE%\.qat` on Windows).
pub fn qat_home_dir() -> PathBuf {
    if let Some(explicit) = std::env::var_os("QAT_HOME") {
        if !explicit.is_empty() {
            return absolute_existing_or_joined(PathBuf::from(explicit));
        }
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    absolute_existing_or_joined(home.join(".qat"))
}

fn absolute_existing_or_joined(path: PathBuf) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(&path) {
        return canonical;
    }
    if path.is_absolute() {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
            if let Ok(canonical_parent) = std::fs::canonicalize(parent) {
                return canonical_parent.join(name);
            }
        }
        return path;
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(&path))
        .unwrap_or(path)
}

/// True when `path` is `hidden` or lies beneath it.
pub fn path_is_hidden(path: &Path, hidden: &[PathBuf]) -> bool {
    hidden
        .iter()
        .any(|root| path == root || path.starts_with(root))
}

/// Operation names that permit writing inside the workspace.
const WRITE_OPERATIONS: [&str; 6] = ["write", "delete", "*", "mcp:write", "mcp:delete", "mcp:*"];
/// Operation names that permit starting processes.
const EXEC_OPERATIONS: [&str; 4] = ["execute", "*", "mcp:execute", "mcp:*"];

fn normalise_op(op: &str) -> String {
    op.trim().to_ascii_lowercase()
}

fn is_loopback_grant(cidr: &str) -> bool {
    let host = cidr.split('/').next().unwrap_or(cidr);
    host.parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn is_loopback_domain(domain: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    d == "localhost" || d.ends_with(".localhost")
}

/// Canonical path rules every confined server needs to start: system
/// libraries and binaries, the dynamic loader cache, locale data, TLS roots,
/// `/dev/null`-style devices, `/proc` (read-only) and `/tmp` for scratch
/// files. Home directories other than the workspace are not included.
fn runtime_rules(extra_read: &[PathBuf]) -> Vec<PathRule> {
    let mut rules = Vec::new();
    let ro_exec = |path: &str| PathRule {
        path: PathBuf::from(path),
        read: true,
        write: false,
        execute: true,
    };
    let ro = |path: &str| PathRule {
        path: PathBuf::from(path),
        read: true,
        write: false,
        execute: false,
    };
    if cfg!(unix) {
        for path in ["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin", "/opt"] {
            if Path::new(path).exists() {
                rules.push(ro_exec(path));
            }
        }
        for path in [
            "/etc",
            // Not the whole `/proc` tree: other processes' status, cmdline
            // and environ stay unreadable. The child adds `/proc/<pid>` for
            // itself after fork. These files are host facts, not process data.
            "/proc/cpuinfo",
            "/proc/meminfo",
            "/proc/stat",
            "/proc/uptime",
            "/proc/loadavg",
            "/proc/filesystems",
            "/proc/mounts",
            "/proc/version",
            "/sys/devices/system/cpu",
            "/usr/local/share/ca-certificates",
        ] {
            if Path::new(path).exists() {
                rules.push(ro(path));
            }
        }
        for path in [
            "/dev/null",
            "/dev/zero",
            "/dev/full",
            "/dev/urandom",
            "/dev/random",
            "/dev/tty",
        ] {
            if Path::new(path).exists() {
                rules.push(PathRule {
                    path: PathBuf::from(path),
                    read: true,
                    write: true,
                    execute: false,
                });
            }
        }
        // No blanket `/tmp` grant: scratch space is a private per-session
        // directory that `spawn` creates and adds (see `linux::spawn`).
    } else if cfg!(windows) {
        for var in [
            "SystemRoot",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramData",
        ] {
            if let Some(value) = std::env::var_os(var) {
                let path = PathBuf::from(value);
                if path.exists() {
                    rules.push(PathRule {
                        path,
                        read: true,
                        write: false,
                        execute: true,
                    });
                }
            }
        }
        if let Some(temp) = std::env::var_os("TEMP") {
            rules.push(PathRule {
                path: PathBuf::from(temp),
                read: true,
                write: true,
                execute: false,
            });
        }
    }
    for path in extra_read {
        rules.push(PathRule {
            path: path.clone(),
            read: true,
            write: false,
            execute: true,
        });
    }
    rules
}

/// Directories that hold the server program and, for interpreters started
/// through `PATH`, the interpreter's own installation prefix (for example
/// `~/.nvm/.../bin/node` needs `~/.nvm/.../lib/node_modules`).
pub fn program_runtime_paths(program: &OsString, args: &[OsString]) -> Vec<PathBuf> {
    let mut out = BTreeSet::new();
    let mut consider = |candidate: &OsString| {
        if let Some(resolved) = resolve_program(candidate) {
            if let Some(dir) = resolved.parent() {
                out.insert(dir.to_path_buf());
                // `<prefix>/bin/x` -> also allow `<prefix>`.
                if dir.file_name().map(|n| n == "bin").unwrap_or(false) {
                    if let Some(prefix) = dir.parent() {
                        if prefix.parent().is_some() && !is_system_prefix(prefix) {
                            out.insert(prefix.to_path_buf());
                        }
                    }
                }
            }
        }
    };
    consider(program);
    // `python server.py`, `node server.js`: the script's directory is usually
    // the workspace; add it read-only so imports next to the script resolve.
    if let Some(first) = args.first() {
        let path = Path::new(first);
        if path.is_file() {
            if let Some(dir) = path.parent().and_then(|d| std::fs::canonicalize(d).ok()) {
                out.insert(dir);
            }
        }
    }
    out.into_iter().collect()
}

fn is_system_prefix(prefix: &Path) -> bool {
    let text = prefix.to_string_lossy();
    text == "/" || text == "/usr" || text == "/usr/local" || text.is_empty()
}

/// Resolve a program name through `PATH` and canonicalise it.
pub fn resolve_program(program: &OsString) -> Option<PathBuf> {
    let path = Path::new(program);
    if path.components().count() > 1 || path.is_absolute() {
        return std::fs::canonicalize(path).ok();
    }
    let search = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&search) {
        let candidate = dir.join(path);
        if candidate.is_file() {
            return std::fs::canonicalize(candidate).ok();
        }
        if cfg!(windows) {
            let with_exe = dir.join(format!("{}.exe", path.to_string_lossy()));
            if with_exe.is_file() {
                return std::fs::canonicalize(with_exe).ok();
            }
        }
    }
    None
}

impl SandboxPolicy {
    /// Derive the kernel policy from the gate's workspace root and scope.
    ///
    /// * The workspace is readable; it is writable only when the scope grants
    ///   `write`, `delete` or `*`.
    /// * `execute` or `*` in the scope allows starting processes; otherwise
    ///   process creation is denied.
    /// * Loopback grants (`localhost`, `127.0.0.0/8`, `::1`) allow TCP to
    ///   loopback. Any other IP/CIDR grant allows the ports in
    ///   [`DEFAULT_EGRESS_PORTS`] to that destination. Domain grants other
    ///   than `localhost` cannot be enforced by address and are listed in
    ///   [`limitations`](Self::limitations).
    /// * No scope at all (`None`) yields the narrowest policy: workspace
    ///   read-only, no network, no process creation.
    pub fn derive(
        workspace: &Path,
        scope: Option<&GrantScope>,
        program: &OsString,
        args: &[OsString],
    ) -> Result<Self, SandboxError> {
        let workspace = std::fs::canonicalize(workspace).map_err(|error| {
            SandboxError::Policy(format!("workspace {}: {error}", workspace.display()))
        })?;
        let ops: Vec<String> = scope
            .map(|s| {
                s.allowed_operations
                    .iter()
                    .map(|o| normalise_op(o))
                    .collect()
            })
            .unwrap_or_default();
        let writable = ops.iter().any(|op| WRITE_OPERATIONS.contains(&op.as_str()));
        let allow_process_create = ops.iter().any(|op| EXEC_OPERATIONS.contains(&op.as_str()));

        let mut paths = runtime_rules(&program_runtime_paths(program, args));
        paths.push(PathRule {
            path: workspace.clone(),
            read: true,
            write: writable,
            execute: allow_process_create,
        });
        // The workspace may sit under /tmp; keep the workspace rule last so a
        // reader sees it, and let backends merge overlapping rules.
        paths.sort();
        paths.dedup();

        let mut loopback_tcp = false;
        let mut egress = Vec::new();
        let mut limitations = Vec::new();
        if let Some(scope) = scope {
            for cidr in &scope.allowed_cidrs {
                if is_loopback_grant(cidr) {
                    loopback_tcp = true;
                } else if !cidr.trim().is_empty() {
                    egress.push(PortRule {
                        destination: cidr.trim().to_string(),
                        ports: DEFAULT_EGRESS_PORTS.to_vec(),
                    });
                }
            }
            for domain in &scope.allowed_domains {
                if is_loopback_domain(domain) {
                    loopback_tcp = true;
                } else if domain.ends_with(".workspace.qat") {
                    // Pseudo-domain for workspace paths; not a network grant.
                } else {
                    limitations.push(format!(
                        "domain grant `{domain}` is enforced by the gate only; the kernel policy works on IP addresses"
                    ));
                }
            }
        }
        egress.sort();
        egress.dedup();
        if !egress.is_empty() {
            limitations.push(format!(
                "non-loopback grants open TCP ports {:?} only",
                DEFAULT_EGRESS_PORTS
            ));
        }
        limitations.push(
            "UDP sockets are denied; Landlock does not filter UDP, so the sandbox refuses AF_INET and AF_INET6 datagram sockets".to_string(),
        );
        limitations.push(
            "other processes' /proc entries are not granted; the child may read host fact files under /proc and its own /proc/<pid>".to_string(),
        );
        if loopback_tcp || !egress.is_empty() {
            limitations.push(
                "unprivileged Landlock filters TCP by port, not by address: a loopback or CIDR grant opens the allowed ports to every address; only the privileged BPF backend restricts destinations by IP".to_string(),
            );
        }
        let home = qat_home_dir();
        limitations.push(format!(
            "QAT home {} is not readable by the confined child, and QAT_HOME is removed from its environment",
            home.display()
        ));

        let policy = Self {
            schema: POLICY_SCHEMA.to_string(),
            workspace,
            paths,
            loopback_tcp,
            egress,
            allow_process_create,
            limitations,
            hidden_paths: vec![home],
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Check structural invariants.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.schema != POLICY_SCHEMA {
            return Err(SandboxError::Policy(format!(
                "unsupported schema {}",
                self.schema
            )));
        }
        if !self.workspace.is_absolute() {
            return Err(SandboxError::Policy("workspace must be absolute".into()));
        }
        if !self.paths.iter().any(|rule| rule.path == self.workspace) {
            return Err(SandboxError::Policy(
                "workspace must appear in the path rules".into(),
            ));
        }
        for rule in &self.paths {
            if !rule.path.is_absolute() {
                return Err(SandboxError::Policy(format!(
                    "path rule {} is not absolute",
                    rule.path.display()
                )));
            }
        }
        for rule in &self.egress {
            if rule.ports.contains(&0) {
                return Err(SandboxError::Policy("port 0 is not a valid grant".into()));
            }
        }
        for path in &self.hidden_paths {
            if !path.is_absolute() {
                return Err(SandboxError::Policy(format!(
                    "hidden path {} is not absolute",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    /// Canonical JSON (sorted keys through `serde_json::Value`).
    pub fn canonical_json(&self) -> String {
        let value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        serde_json::to_string(&value).unwrap_or_default()
    }

    /// SHA-256 of [`canonical_json`](Self::canonical_json).
    pub fn policy_id(&self) -> String {
        hex::encode(Sha256::digest(self.canonical_json().as_bytes()))
    }

    /// True when the policy grants any TCP destination.
    pub fn allows_any_tcp(&self) -> bool {
        self.loopback_tcp || !self.egress.is_empty()
    }

    /// Every TCP port the policy allows for `connect`, across destinations.
    pub fn allowed_connect_ports(&self) -> BTreeSet<u16> {
        let mut ports = BTreeSet::new();
        for rule in &self.egress {
            ports.extend(rule.ports.iter().copied());
        }
        ports
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static HOME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn auto_scope() -> GrantScope {
        GrantScope {
            allowed_operations: vec!["read".into(), "list".into(), "recon".into()],
            allowed_domains: vec!["localhost".into(), "*.workspace.qat".into()],
            allowed_cidrs: vec!["127.0.0.1/32".into(), "::1/128".into()],
        }
    }

    #[test]
    fn auto_scope_derives_read_only_workspace_loopback_and_no_processes() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let policy =
            SandboxPolicy::derive(dir.path(), Some(&auto_scope()), &OsString::from("sh"), &[])
                .unwrap();
        let ws = policy
            .paths
            .iter()
            .find(|rule| rule.path == policy.workspace)
            .unwrap();
        assert!(ws.read && !ws.write && !ws.execute);
        assert!(policy.loopback_tcp);
        assert!(policy.egress.is_empty());
        assert!(!policy.allow_process_create);
        assert_eq!(policy.policy_id().len(), 64);
        assert_eq!(
            policy.policy_id(),
            SandboxPolicy::derive(dir.path(), Some(&auto_scope()), &OsString::from("sh"), &[])
                .unwrap()
                .policy_id()
        );
    }

    #[test]
    fn write_and_execute_grants_widen_only_their_own_dimension() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let mut scope = auto_scope();
        scope.allowed_operations.push("write".into());
        let policy =
            SandboxPolicy::derive(dir.path(), Some(&scope), &OsString::from("sh"), &[]).unwrap();
        let ws = policy
            .paths
            .iter()
            .find(|r| r.path == policy.workspace)
            .unwrap();
        assert!(ws.write);
        assert!(!policy.allow_process_create);

        let mut scope = auto_scope();
        scope.allowed_operations.push("execute".into());
        let policy =
            SandboxPolicy::derive(dir.path(), Some(&scope), &OsString::from("sh"), &[]).unwrap();
        let ws = policy
            .paths
            .iter()
            .find(|r| r.path == policy.workspace)
            .unwrap();
        assert!(!ws.write);
        assert!(policy.allow_process_create);
    }

    #[test]
    fn no_scope_is_the_narrowest_policy() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let policy = SandboxPolicy::derive(dir.path(), None, &OsString::from("sh"), &[]).unwrap();
        assert!(!policy.loopback_tcp);
        assert!(!policy.allows_any_tcp());
        assert!(!policy.allow_process_create);
        let ws = policy
            .paths
            .iter()
            .find(|r| r.path == policy.workspace)
            .unwrap();
        assert!(!ws.write);
    }

    #[test]
    fn non_loopback_cidr_opens_default_ports_and_domains_are_listed_as_limits() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let scope = GrantScope {
            allowed_operations: vec!["recon".into()],
            allowed_domains: vec!["api.example.com".into()],
            allowed_cidrs: vec!["10.0.0.0/8".into()],
        };
        let policy =
            SandboxPolicy::derive(dir.path(), Some(&scope), &OsString::from("sh"), &[]).unwrap();
        assert!(!policy.loopback_tcp);
        assert_eq!(policy.egress.len(), 1);
        assert_eq!(policy.egress[0].destination, "10.0.0.0/8");
        assert_eq!(
            policy.allowed_connect_ports(),
            DEFAULT_EGRESS_PORTS.iter().copied().collect()
        );
        assert!(policy
            .limitations
            .iter()
            .any(|l| l.contains("api.example.com")));
    }

    #[test]
    fn home_directories_are_not_runtime_paths() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let policy = SandboxPolicy::derive(dir.path(), None, &OsString::from("sh"), &[]).unwrap();
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            assert!(!policy.paths.iter().any(|rule| rule.path == home));
        }
        assert!(!policy
            .paths
            .iter()
            .any(|rule| rule.path == Path::new("/proc")));
        assert!(policy
            .hidden_paths
            .iter()
            .any(|path| path == &qat_home_dir()));
    }

    #[test]
    fn qat_home_inside_the_workspace_is_listed_as_hidden() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("qat-home");
        std::fs::create_dir(&home).unwrap();
        let previous = std::env::var_os("QAT_HOME");
        std::env::set_var("QAT_HOME", &home);
        let policy = SandboxPolicy::derive(dir.path(), None, &OsString::from("sh"), &[]);
        match previous {
            Some(value) => std::env::set_var("QAT_HOME", value),
            None => std::env::remove_var("QAT_HOME"),
        }
        let policy = policy.unwrap();
        let canonical = std::fs::canonicalize(&home).unwrap();
        assert!(policy.hidden_paths.contains(&canonical));
        assert!(path_is_hidden(
            &canonical.join("keys"),
            &policy.hidden_paths
        ));
        assert!(!path_is_hidden(dir.path(), &policy.hidden_paths));
    }

    #[test]
    fn validation_rejects_relative_workspace_and_port_zero() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let mut policy =
            SandboxPolicy::derive(dir.path(), None, &OsString::from("sh"), &[]).unwrap();
        policy.egress.push(PortRule {
            destination: "10.0.0.0/8".into(),
            ports: vec![0],
        });
        assert!(policy.validate().is_err());
        let mut policy =
            SandboxPolicy::derive(dir.path(), None, &OsString::from("sh"), &[]).unwrap();
        policy.workspace = PathBuf::from("relative");
        assert!(policy.validate().is_err());
        assert!(SandboxPolicy::derive(
            Path::new("does-not-exist-qat"),
            None,
            &OsString::from("sh"),
            &[]
        )
        .is_err());
    }
}
