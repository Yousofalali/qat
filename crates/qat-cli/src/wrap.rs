//! `qat wrap` — put `qat proxy` in front of MCP servers already configured
//! in common agent clients.
//!
//! The command finds the client's MCP configuration, rewrites each chosen
//! stdio server so the client launches `qat proxy` instead of the original
//! command, and records a backup plus a manifest so `qat wrap --undo` can
//! restore the original bytes.
//!
//! What this command does **not** do:
//!
//! * It wraps a plain Streamable HTTP entry (`url`, and optionally
//!   `"type": "http"`) by turning it into a stdio `qat proxy-http --url ...`
//!   command. Entries with headers, OAuth or any other setting stay as they
//!   are, because those settings are not carried into the gate. SSE and
//!   WebSocket entries are listed and left unchanged.
//! * It does not rewrite Codex `config.toml`, JetBrains IDE settings, or
//!   Claude Desktop connectors (remote servers added in the Claude UI).
//! * It is not a sandbox. After wrap, only the rewritten MCP stdio servers
//!   pass through `qat proxy`. Built-in client tools are untouched.
//! * Rewriting JSON drops comments and the original key order's surrounding
//!   whitespace. The backup keeps the original bytes.
//!
//! Client paths and entry shapes were checked against the vendors' published
//! configuration docs in December 2026:
//!
//! * Claude Desktop: `claude_desktop_config.json`, top-level `mcpServers`,
//!   stdio `command` / `args` / `env`. Remote connectors are not in this file.
//! * Claude Code: user and local servers in `~/.claude.json` (`mcpServers` and
//!   `projects.<path>.mcpServers`); project servers in `.mcp.json`.
//! * Cursor: `~/.cursor/mcp.json` and `<workspace>/.cursor/mcp.json`,
//!   `mcpServers`.
//! * VS Code Local harness (deprecated, still read through February 2027):
//!   user `mcp.json` and `.vscode/mcp.json`, top-level `servers`.
//! * GitHub Copilot: `~/.copilot/mcp-config.json`, plus workspace `.mcp.json`
//!   and `.github/mcp.json` from `--workspace` up to the Git root. Those
//!   workspace files may use `mcpServers` or a bare top-level server map.
//! * Gemini CLI: `~/.gemini/settings.json`, `mcpServers`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Arguments for `qat wrap`.
#[derive(Debug, Args, Clone)]
pub struct WrapArgs {
    /// List discovered MCP servers and exit without changing any file.
    #[arg(long)]
    pub list: bool,
    /// Restore every configuration file recorded in the wrap manifest.
    #[arg(long)]
    pub undo: bool,
    /// Only this client id: claude-desktop, claude-code, cursor, vscode,
    /// copilot, gemini.
    #[arg(long, value_name = "CLIENT")]
    pub client: Option<String>,
    /// Only this server name. Repeatable.
    #[arg(long = "server", value_name = "NAME")]
    pub servers: Vec<String>,
    /// Project directory used to find project-scoped configs (default: cwd).
    #[arg(long, value_name = "DIR")]
    pub workspace: Option<PathBuf>,
    /// QAT home for the wrap manifest, ledger and session proofs
    /// (default: QAT_HOME or ~/.qat).
    #[arg(long, value_name = "DIR", env = "QAT_HOME")]
    pub home: Option<PathBuf>,
    /// Absolute `qat` binary written into client configs (default: this process).
    #[arg(long, value_name = "PATH")]
    pub qat_bin: Option<PathBuf>,
    /// Wrap without `--auto-scope`. Every `tools/call` is then default-denied.
    #[arg(long)]
    pub deny_all: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Override the home directory used to locate client configs.
    #[arg(long, value_name = "DIR", hide = true)]
    pub config_home: Option<PathBuf>,
    /// Override the OS layout used to locate client configs: linux, macos, windows.
    #[arg(long, value_name = "OS", hide = true)]
    pub config_os: Option<String>,
    /// Override `%APPDATA%` when the config OS is windows.
    #[arg(long, value_name = "DIR", hide = true)]
    pub config_appdata: Option<PathBuf>,
}

/// Which desktop OS layout to use when locating client configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigOs {
    Linux,
    Macos,
    Windows,
}

impl ConfigOs {
    fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "linux" => Ok(Self::Linux),
            "macos" | "darwin" => Ok(Self::Macos),
            "windows" | "win32" => Ok(Self::Windows),
            other => bail!("unknown --config-os `{other}`; expected linux, macos or windows"),
        }
    }

    fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }
}

/// Inputs that decide where client configuration files live.
#[derive(Debug, Clone)]
pub struct WrapLayout {
    pub os: ConfigOs,
    pub home: PathBuf,
    pub appdata: PathBuf,
    pub xdg_config: PathBuf,
    pub workspace: PathBuf,
    pub claude_config_dir: Option<PathBuf>,
    pub copilot_home: Option<PathBuf>,
}

/// One MCP configuration file this command knows how to read.
#[derive(Debug, Clone)]
pub struct ConfigTarget {
    pub client: &'static str,
    pub scope: String,
    pub path: PathBuf,
    pub servers_key: ServersKey,
}

/// How a client file stores its server map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServersKey {
    /// Top-level `mcpServers`.
    McpServers,
    /// Top-level `servers` (VS Code Local harness).
    Servers,
    /// Claude Code `~/.claude.json`: top-level `mcpServers` plus
    /// `projects.<abs path>.mcpServers`.
    ClaudeCodeState,
    /// Copilot workspace file: `mcpServers`, or a bare top-level server map.
    CopilotWorkspace,
}

/// One discovered server.
#[derive(Debug, Clone, Serialize)]
pub struct FoundServer {
    pub client: String,
    pub scope: String,
    pub path: String,
    pub name: String,
    pub transport: String,
    pub already_wrapped: bool,
    pub command: Option<String>,
    pub url: Option<String>,
}

/// Result of one wrap, list or undo run.
#[derive(Debug, Clone, Serialize)]
pub struct WrapReport {
    pub action: String,
    pub servers: Vec<FoundServer>,
    pub rewritten: Vec<String>,
    pub skipped: Vec<String>,
    pub restored: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WrapManifest {
    version: u32,
    files: Vec<ManifestFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManifestFile {
    path: String,
    backup: String,
    /// SHA-256 of the file as wrap left it. Empty when the backup is not what
    /// the file held right before the last wrap: undo then takes back only the
    /// wrapped entries instead of restoring the backup.
    #[serde(default)]
    written: String,
}

/// Run `qat wrap`.
pub fn run_wrap(args: &WrapArgs) -> Result<()> {
    let report = execute_wrap(args)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_report(&report);
    }
    Ok(())
}

/// Execute wrap, list or undo and return the report. Used by tests.
pub fn execute_wrap(args: &WrapArgs) -> Result<WrapReport> {
    if args.list && args.undo {
        bail!("pass either --list or --undo, not both");
    }
    let layout = layout_from_args(args)?;
    let qat_home = args.home.clone().unwrap_or_else(qat_core_lib::data_dir);
    if args.undo {
        return undo_wrap(&qat_home);
    }
    let targets = discover_targets(&layout);
    let mut found = Vec::new();
    let mut notes = Vec::new();
    for target in &targets {
        match read_servers(target) {
            Ok(servers) => found.extend(servers),
            Err(error) => notes.push(format!("{}: {error:#}", target.path.display())),
        }
    }
    found.retain(|server| filter_server(args, server));
    if args.list {
        return Ok(WrapReport {
            action: "list".to_string(),
            servers: found,
            rewritten: Vec::new(),
            skipped: Vec::new(),
            restored: Vec::new(),
            notes,
        });
    }
    apply_wrap(args, &layout, &qat_home, &targets, found, notes)
}

fn layout_from_args(args: &WrapArgs) -> Result<WrapLayout> {
    let os = match &args.config_os {
        Some(raw) => ConfigOs::parse(raw)?,
        None => ConfigOs::current(),
    };
    let home = match &args.config_home {
        Some(path) => path.clone(),
        None => home_dir()?,
    };
    let appdata = match &args.config_appdata {
        Some(path) => path.clone(),
        None => std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Roaming")),
    };
    let xdg_config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| home.join(".config"));
    let workspace = match &args.workspace {
        Some(path) => path.clone(),
        None => std::env::current_dir().context("resolving the current directory as workspace")?,
    };
    let claude_config_dir = std::env::var_os("CLAUDE_CONFIG_DIR")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty());
    let copilot_home = std::env::var_os("COPILOT_HOME")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty());
    Ok(WrapLayout {
        os,
        home,
        appdata,
        xdg_config,
        workspace,
        claude_config_dir,
        copilot_home,
    })
}

fn home_dir() -> Result<PathBuf> {
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let path = PathBuf::from(home);
        if !path.as_os_str().is_empty() {
            return Ok(path);
        }
    }
    bail!("could not determine the home directory (set HOME or USERPROFILE)")
}

/// Configuration files this command looks for, whether or not they exist.
pub fn discover_targets(layout: &WrapLayout) -> Vec<ConfigTarget> {
    let mut targets = Vec::new();
    targets.push(ConfigTarget {
        client: "claude-desktop",
        scope: "user".to_string(),
        path: claude_desktop_config(layout),
        servers_key: ServersKey::McpServers,
    });
    let claude_state = layout
        .claude_config_dir
        .clone()
        .unwrap_or_else(|| layout.home.clone())
        .join(".claude.json");
    // CLAUDE_CONFIG_DIR, when set, replaces ~/.claude as the configuration
    // home; the state file then lives inside that directory.
    let claude_state = if layout.claude_config_dir.is_some() {
        layout
            .claude_config_dir
            .as_ref()
            .expect("checked")
            .join(".claude.json")
    } else {
        claude_state
    };
    targets.push(ConfigTarget {
        client: "claude-code",
        scope: "user".to_string(),
        path: claude_state,
        servers_key: ServersKey::ClaudeCodeState,
    });
    targets.push(ConfigTarget {
        client: "claude-code",
        scope: "project".to_string(),
        path: layout.workspace.join(".mcp.json"),
        servers_key: ServersKey::McpServers,
    });
    targets.push(ConfigTarget {
        client: "cursor",
        scope: "user".to_string(),
        path: layout.home.join(".cursor").join("mcp.json"),
        servers_key: ServersKey::McpServers,
    });
    targets.push(ConfigTarget {
        client: "cursor",
        scope: "project".to_string(),
        path: layout.workspace.join(".cursor").join("mcp.json"),
        servers_key: ServersKey::McpServers,
    });
    targets.push(ConfigTarget {
        client: "vscode",
        scope: "user".to_string(),
        path: vscode_user_mcp(layout),
        servers_key: ServersKey::Servers,
    });
    targets.push(ConfigTarget {
        client: "vscode",
        scope: "project".to_string(),
        path: layout.workspace.join(".vscode").join("mcp.json"),
        servers_key: ServersKey::Servers,
    });
    let copilot_home = layout
        .copilot_home
        .clone()
        .unwrap_or_else(|| layout.home.join(".copilot"));
    targets.push(ConfigTarget {
        client: "copilot",
        scope: "user".to_string(),
        path: copilot_home.join("mcp-config.json"),
        servers_key: ServersKey::McpServers,
    });
    for dir in copilot_project_dirs(&layout.workspace) {
        let scope = if dir == layout.workspace {
            "project".to_string()
        } else {
            format!("project:{}", dir.display())
        };
        targets.push(ConfigTarget {
            client: "copilot",
            scope: scope.clone(),
            path: dir.join(".mcp.json"),
            servers_key: ServersKey::CopilotWorkspace,
        });
        targets.push(ConfigTarget {
            client: "copilot",
            scope,
            path: dir.join(".github").join("mcp.json"),
            servers_key: ServersKey::CopilotWorkspace,
        });
    }
    targets.push(ConfigTarget {
        client: "gemini",
        scope: "user".to_string(),
        path: layout.home.join(".gemini").join("settings.json"),
        servers_key: ServersKey::McpServers,
    });
    targets
}

fn claude_desktop_config(layout: &WrapLayout) -> PathBuf {
    match layout.os {
        ConfigOs::Macos => layout
            .home
            .join("Library")
            .join("Application Support")
            .join("Claude")
            .join("claude_desktop_config.json"),
        ConfigOs::Windows => layout
            .appdata
            .join("Claude")
            .join("claude_desktop_config.json"),
        ConfigOs::Linux => layout
            .xdg_config
            .join("Claude")
            .join("claude_desktop_config.json"),
    }
}

/// Copilot CLI loads workspace MCP files from the working directory up to the
/// Git root. With no Git root, only `--workspace` is searched.
fn copilot_project_dirs(workspace: &Path) -> Vec<PathBuf> {
    let mut current = workspace.to_path_buf();
    let mut chain = Vec::new();
    loop {
        chain.push(current.clone());
        if current.join(".git").exists() {
            return chain;
        }
        match current.parent() {
            Some(parent) if parent != current.as_path() => current = parent.to_path_buf(),
            _ => return vec![workspace.to_path_buf()],
        }
    }
}

fn vscode_user_mcp(layout: &WrapLayout) -> PathBuf {
    match layout.os {
        ConfigOs::Macos => layout
            .home
            .join("Library")
            .join("Application Support")
            .join("Code")
            .join("User")
            .join("mcp.json"),
        ConfigOs::Windows => layout.appdata.join("Code").join("User").join("mcp.json"),
        ConfigOs::Linux => layout.xdg_config.join("Code").join("User").join("mcp.json"),
    }
}

fn filter_server(args: &WrapArgs, server: &FoundServer) -> bool {
    if let Some(client) = &args.client {
        if server.client != *client {
            return false;
        }
    }
    if !args.servers.is_empty() && !args.servers.iter().any(|name| name == &server.name) {
        return false;
    }
    true
}

fn read_servers(target: &ConfigTarget) -> Result<Vec<FoundServer>> {
    if !target.path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&target.path)
        .with_context(|| format!("reading {}", target.path.display()))?;
    let value =
        parse_client_json(&raw).with_context(|| format!("parsing {}", target.path.display()))?;
    let mut found = Vec::new();
    for (scope, name, entry) in iter_server_entries(target, &value) {
        found.push(describe_server(target, &scope, &name, entry));
    }
    Ok(found)
}

fn iter_server_entries<'a>(
    target: &ConfigTarget,
    value: &'a Value,
) -> Vec<(String, String, &'a Value)> {
    let mut out = Vec::new();
    match target.servers_key {
        ServersKey::McpServers => {
            collect_map(value.get("mcpServers"), &target.scope, &mut out);
        }
        ServersKey::Servers => {
            collect_map(value.get("servers"), &target.scope, &mut out);
        }
        ServersKey::ClaudeCodeState => {
            collect_map(value.get("mcpServers"), "user", &mut out);
            if let Some(projects) = value.get("projects").and_then(Value::as_object) {
                for (project, project_value) in projects {
                    let scope = format!("local:{project}");
                    collect_map(project_value.get("mcpServers"), &scope, &mut out);
                }
            }
        }
        ServersKey::CopilotWorkspace => {
            if value.get("mcpServers").is_some() {
                collect_map(value.get("mcpServers"), &target.scope, &mut out);
            } else {
                collect_bare_servers(value, &target.scope, &mut out);
            }
        }
    }
    out
}

fn collect_bare_servers<'a>(
    value: &'a Value,
    scope: &str,
    out: &mut Vec<(String, String, &'a Value)>,
) {
    let Some(Value::Object(entries)) = Some(value) else {
        return;
    };
    for (name, entry) in entries {
        if looks_like_server(entry) {
            out.push((scope.to_string(), name.clone(), entry));
        }
    }
}

fn looks_like_server(entry: &Value) -> bool {
    entry.get("command").is_some()
        || entry.get("url").is_some()
        || entry.get("httpUrl").is_some()
        || entry.get("type").is_some()
}

fn collect_map<'a>(
    map: Option<&'a Value>,
    scope: &str,
    out: &mut Vec<(String, String, &'a Value)>,
) {
    let Some(Value::Object(entries)) = map else {
        return;
    };
    for (name, entry) in entries {
        out.push((scope.to_string(), name.clone(), entry));
    }
}

fn describe_server(target: &ConfigTarget, scope: &str, name: &str, entry: &Value) -> FoundServer {
    let command = entry
        .get("command")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let url = entry
        .get("url")
        .or_else(|| entry.get("httpUrl"))
        .or_else(|| entry.get("serverUrl"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let transport = if already_wrapped(entry) {
        "stdio-wrapped".to_string()
    } else if command.is_some() {
        "stdio".to_string()
    } else if url.is_some() {
        entry
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("http")
            .to_string()
    } else {
        "unknown".to_string()
    };
    FoundServer {
        client: target.client.to_string(),
        scope: scope.to_string(),
        path: target.path.display().to_string(),
        name: name.to_string(),
        transport,
        already_wrapped: already_wrapped(entry),
        command,
        url,
    }
}

fn already_wrapped(entry: &Value) -> bool {
    let command = entry.get("command").and_then(Value::as_str).unwrap_or("");
    let file_name = Path::new(command)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(command);
    let is_qat = file_name.eq_ignore_ascii_case("qat") || file_name.eq_ignore_ascii_case("qat.exe");
    let args = entry
        .get("args")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    is_qat
        && args.iter().any(|arg| {
            matches!(
                arg.as_str(),
                Some("proxy") | Some("mcp") | Some("proxy-http")
            )
        })
}

fn apply_wrap(
    args: &WrapArgs,
    layout: &WrapLayout,
    qat_home: &Path,
    targets: &[ConfigTarget],
    found: Vec<FoundServer>,
    mut notes: Vec<String>,
) -> Result<WrapReport> {
    let qat_bin = match &args.qat_bin {
        Some(path) => absolutize(path)?,
        None => std::env::current_exe().context("resolving the current qat executable")?,
    };
    let qat_bin_text = qat_bin.display().to_string();
    fs::create_dir_all(qat_home)
        .with_context(|| format!("creating QAT home {}", qat_home.display()))?;
    let proof_dir = qat_home.join("wrap-proofs");
    fs::create_dir_all(&proof_dir).with_context(|| format!("creating {}", proof_dir.display()))?;

    let mut rewritten = Vec::new();
    let mut skipped = Vec::new();
    let mut manifest = load_manifest(qat_home).unwrap_or(WrapManifest {
        version: 1,
        files: Vec::new(),
    });

    let wanted: BTreeSet<(String, String, String)> = found
        .iter()
        .map(|server| {
            (
                server.client.clone(),
                server.path.clone(),
                server.name.clone(),
            )
        })
        .collect();

    for target in targets {
        if !target.path.exists() {
            continue;
        }
        if args
            .client
            .as_ref()
            .is_some_and(|client| client != target.client)
        {
            continue;
        }
        let original =
            fs::read(&target.path).with_context(|| format!("reading {}", target.path.display()))?;
        let text = String::from_utf8_lossy(&original);
        let mut value = match parse_client_json(&text) {
            Ok(value) => value,
            Err(error) => {
                notes.push(format!("{}: {error:#}", target.path.display()));
                continue;
            }
        };
        let mut changed = false;
        let workspace = workspace_for(target, layout);
        let names = server_names(target, &value);
        for (scope, name) in names {
            let key = (
                target.client.to_string(),
                target.path.display().to_string(),
                name.clone(),
            );
            if !wanted.contains(&key) {
                continue;
            }
            let Some(entry) = server_entry_mut(target, &mut value, &scope, &name) else {
                continue;
            };
            if already_wrapped(entry) {
                skipped.push(format!(
                    "{} {} {} (already wrapped)",
                    target.client, scope, name
                ));
                continue;
            }
            let proof = proof_dir.join(proof_file_name(target.client, &scope, &name));
            if entry.get("command").and_then(Value::as_str).is_some() {
                wrap_stdio_entry(
                    entry,
                    &qat_bin_text,
                    qat_home,
                    &workspace,
                    &proof,
                    !args.deny_all,
                )?;
                rewritten.push(format!("{} {} {}", target.client, scope, name));
                changed = true;
                continue;
            }
            match http_wrap_plan(target, entry) {
                Ok(plan) => {
                    wrap_http_entry(
                        entry,
                        &qat_bin_text,
                        qat_home,
                        &workspace,
                        &proof,
                        !args.deny_all,
                        plan,
                    )?;
                    rewritten.push(format!("{} {} {}", target.client, scope, name));
                    changed = true;
                }
                Err(reason) => skipped.push(format!(
                    "{} {} {} ({reason}; left unchanged)",
                    target.client, scope, name
                )),
            }
        }
        if !changed {
            continue;
        }
        let path_text = target.path.display().to_string();
        let backup = backup_path(&target.path);
        let known = manifest
            .files
            .iter()
            .position(|file| file.path == path_text);
        // The backup may be restored as a whole only if nobody changed the
        // file since it was taken.
        let backup_is_current = match known {
            Some(index) => manifest.files[index].written == digest(&original),
            None => !backup.exists(),
        };
        if !backup.exists() {
            // A copy keeps the permissions: these files can hold tokens.
            fs::copy(&target.path, &backup)
                .with_context(|| format!("writing backup {}", backup.display()))?;
        }
        let encoded =
            serde_json::to_string_pretty(&value).context("encoding wrapped MCP configuration")?;
        let mut out = encoded;
        out.push('\n');
        let written = if backup_is_current {
            digest(out.as_bytes())
        } else {
            String::new()
        };
        match known {
            Some(index) => manifest.files[index].written = written,
            None => manifest.files.push(ManifestFile {
                path: path_text,
                backup: backup.display().to_string(),
                written,
            }),
        }
        // The manifest goes first: undo must know every file that was touched,
        // also when a later file cannot be written.
        store_manifest(qat_home, &manifest)?;
        replace_file(&target.path, out.as_bytes())?;
    }

    if rewritten.is_empty() && skipped.is_empty() {
        notes.push("no matching MCP servers were found".to_string());
    }
    notes.push(
        "SSE and WebSocket entries, HTTP entries with headers, OAuth or extra settings, Claude Desktop connectors, Codex config.toml and JetBrains settings are not rewritten."
            .to_string(),
    );
    notes.push(
        "Restart the client after wrap. Each rewritten server writes one proof path; a later session overwrites that file."
            .to_string(),
    );
    Ok(WrapReport {
        action: "apply".to_string(),
        servers: found,
        rewritten,
        skipped,
        restored: Vec::new(),
        notes,
    })
}

fn workspace_for(target: &ConfigTarget, layout: &WrapLayout) -> PathBuf {
    if target.scope == "project" {
        layout.workspace.clone()
    } else {
        layout.workspace.clone()
    }
}

fn wrap_stdio_entry(
    entry: &mut Value,
    qat_bin: &str,
    qat_home: &Path,
    workspace: &Path,
    proof: &Path,
    auto_scope: bool,
) -> Result<()> {
    let object = entry
        .as_object_mut()
        .ok_or_else(|| anyhow!("server entry is not a JSON object"))?;
    let original_command = object
        .get("command")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("stdio server is missing command"))?
        .to_string();
    let original_args = match object.get("args") {
        Some(Value::Array(items)) => items.clone(),
        Some(_) => bail!("stdio server args must be an array"),
        None => Vec::new(),
    };
    let mut args = vec![
        json!("proxy"),
        json!("--workspace"),
        json!(workspace.display().to_string()),
        json!("--home"),
        json!(qat_home.display().to_string()),
        json!("--proof-out"),
        json!(proof.display().to_string()),
    ];
    if auto_scope {
        args.insert(1, json!("--auto-scope"));
    }
    args.push(json!("--"));
    args.push(json!(original_command.clone()));
    args.extend(original_args.iter().cloned());
    object.insert("command".to_string(), json!(qat_bin));
    object.insert("args".to_string(), Value::Array(args));
    // Do not add extra keys. Claude Desktop has rewritten this file when an
    // entry contained a field it did not expect. The original command stays
    // in the arguments after `--`; undo restores the backup or, when the file
    // was changed since, reads the command from there.
    Ok(())
}

/// What to change `type` to when a remote entry becomes a local command.
#[derive(Debug, Clone, Copy)]
struct HttpWrapPlan {
    /// `None` when the entry had no `type`; otherwise the client's stdio type.
    stdio_type: Option<&'static str>,
}

/// Decide whether a remote MCP entry is a plain Streamable HTTP server that
/// wrap can rewrite into `qat proxy-http --url ...`.
///
/// Only `url` and an optional `"type": "http"` are accepted. A `headers`
/// object, OAuth block or any other client setting is not carried into the
/// gate, so such entries are left alone and the reason is reported. This keeps
/// the rewrite lossless: undo can put the same `url` (and type) back.
fn http_wrap_plan(
    target: &ConfigTarget,
    entry: &Value,
) -> std::result::Result<HttpWrapPlan, String> {
    let Some(object) = entry.as_object() else {
        return Err("entry is not a JSON object".to_string());
    };
    if object.contains_key("httpUrl")
        || object.contains_key("serverUrl")
        || object.contains_key("wsUrl")
    {
        return Err("legacy SSE or WebSocket entry is not Streamable HTTP".to_string());
    }
    let Some(url) = object.get("url").and_then(Value::as_str) else {
        return Err(format!(
            "{} is not a stdio or Streamable HTTP server",
            object
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("remote")
        ));
    };
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("url is not http:// or https://".to_string());
    }
    if url.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("url contains whitespace or control characters".to_string());
    }
    let extra: Vec<&str> = object
        .keys()
        .map(String::as_str)
        .filter(|key| *key != "url" && *key != "type")
        .collect();
    if !extra.is_empty() {
        return Err(format!(
            "has extra settings ({}) that qat proxy-http --url cannot carry; left for a manual wrap",
            extra.join(", ")
        ));
    }
    let stdio_type = match object.get("type").and_then(Value::as_str) {
        None => None,
        Some(kind) if kind.eq_ignore_ascii_case("http") => match target.client {
            "claude-code" | "vscode" => Some("stdio"),
            "copilot" => Some("local"),
            _ => {
                return Err(format!(
                    "`{kind}` entry on {} has a client-specific type; left for a manual wrap",
                    target.client
                ))
            }
        },
        Some(kind)
            if kind.eq_ignore_ascii_case("sse")
                || kind.eq_ignore_ascii_case("ws")
                || kind.eq_ignore_ascii_case("websocket") =>
        {
            return Err(format!("{kind} is not Streamable HTTP"))
        }
        Some(kind) => return Err(format!("type `{kind}` is not Streamable HTTP")),
    };
    Ok(HttpWrapPlan { stdio_type })
}

/// Rewrite one plain Streamable HTTP entry so the client launches
/// `qat proxy-http --url <url>` instead of opening the URL itself.
fn wrap_http_entry(
    entry: &mut Value,
    qat_bin: &str,
    qat_home: &Path,
    workspace: &Path,
    proof: &Path,
    auto_scope: bool,
    plan: HttpWrapPlan,
) -> Result<()> {
    let object = entry
        .as_object_mut()
        .ok_or_else(|| anyhow!("server entry is not a JSON object"))?;
    let url = object
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("HTTP server is missing url"))?
        .to_string();
    let mut args = vec![json!("proxy-http"), json!("--url"), json!(url)];
    if auto_scope {
        args.push(json!("--auto-scope"));
    }
    args.extend([
        json!("--workspace"),
        json!(workspace.display().to_string()),
        json!("--home"),
        json!(qat_home.display().to_string()),
        json!("--proof-out"),
        json!(proof.display().to_string()),
    ]);
    object.remove("url");
    if let Some(stdio_type) = plan.stdio_type {
        object.insert("type".to_string(), json!(stdio_type));
    }
    object.insert("command".to_string(), json!(qat_bin));
    object.insert("args".to_string(), Value::Array(args));
    Ok(())
}

/// Take back one entry that wrap rewrote from a Streamable HTTP `url` into
/// `qat proxy-http --url ...`. Only entries whose `--proof-out` is under this
/// QAT home's wrap-proofs directory are touched; a hand-written command stays.
fn unwrap_http_entry(object: &mut serde_json::Map<String, Value>, proof_dir: &Path) -> bool {
    let Some(args) = object.get("args").and_then(Value::as_array) else {
        return false;
    };
    if args.first().and_then(Value::as_str) != Some("proxy-http") {
        return false;
    }
    let value_of = |flag: &str| {
        let index = args.iter().position(|arg| arg.as_str() == Some(flag))?;
        args.get(index + 1).and_then(Value::as_str)
    };
    let Some(proof) = value_of("--proof-out") else {
        return false;
    };
    if Path::new(proof).parent() != Some(proof_dir) {
        return false;
    }
    let Some(url) = value_of("--url").map(ToOwned::to_owned) else {
        return false;
    };
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return false;
    }
    // Wrap never writes headers; an entry that has them is not ours.
    if args.iter().any(|arg| arg.as_str() == Some("--header")) {
        return false;
    }
    let typed = object
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind == "stdio" || kind == "local");
    object.remove("command");
    object.remove("args");
    object.insert("url".to_string(), json!(url));
    if typed {
        object.insert("type".to_string(), json!("http"));
    }
    true
}

fn server_names(target: &ConfigTarget, value: &Value) -> Vec<(String, String)> {
    iter_server_entries(target, value)
        .into_iter()
        .map(|(scope, name, _)| (scope, name))
        .collect()
}

fn server_entry_mut<'a>(
    target: &ConfigTarget,
    value: &'a mut Value,
    scope: &str,
    name: &str,
) -> Option<&'a mut Value> {
    match target.servers_key {
        ServersKey::McpServers => value
            .get_mut("mcpServers")
            .and_then(Value::as_object_mut)
            .and_then(|map| map.get_mut(name)),
        ServersKey::Servers => value
            .get_mut("servers")
            .and_then(Value::as_object_mut)
            .and_then(|map| map.get_mut(name)),
        ServersKey::ClaudeCodeState => {
            if scope == "user" {
                value
                    .get_mut("mcpServers")
                    .and_then(Value::as_object_mut)
                    .and_then(|map| map.get_mut(name))
            } else if let Some(project) = scope.strip_prefix("local:") {
                value
                    .get_mut("projects")
                    .and_then(Value::as_object_mut)
                    .and_then(|projects| projects.get_mut(project))
                    .and_then(Value::as_object_mut)
                    .and_then(|project| project.get_mut("mcpServers"))
                    .and_then(Value::as_object_mut)
                    .and_then(|map| map.get_mut(name))
            } else {
                None
            }
        }
        ServersKey::CopilotWorkspace => {
            if value.get("mcpServers").is_some() {
                value
                    .get_mut("mcpServers")
                    .and_then(Value::as_object_mut)
                    .and_then(|map| map.get_mut(name))
            } else {
                value.as_object_mut().and_then(|map| map.get_mut(name))
            }
        }
    }
}

fn proof_file_name(client: &str, scope: &str, name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(client.as_bytes());
    hasher.update([0]);
    hasher.update(scope.as_bytes());
    hasher.update([0]);
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    format!(
        "{}-{}-{}-{}.qat-proof",
        sanitize(client),
        sanitize(scope),
        sanitize(name),
        hex::encode(&digest[..4])
    )
}

fn undo_wrap(qat_home: &Path) -> Result<WrapReport> {
    let manifest = load_manifest(qat_home)
        .with_context(|| format!("no wrap manifest at {}", manifest_path(qat_home).display()))?;
    let mut restored = Vec::new();
    let mut notes = Vec::new();
    let mut left = Vec::new();
    for file in &manifest.files {
        let backup = PathBuf::from(&file.backup);
        let path = PathBuf::from(&file.path);
        if !path.exists() {
            notes.push(format!(
                "{} is gone, nothing to undo there; its backup is kept at {}",
                path.display(),
                backup.display()
            ));
            continue;
        }
        let current = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let original = fs::read(&backup).ok();
        match original {
            // Nobody touched the file since wrap: the original bytes go back.
            Some(original) if digest(&current) == file.written => {
                replace_file(&path, &original)?;
                fs::remove_file(&backup)
                    .with_context(|| format!("removing backup {}", backup.display()))?;
            }
            // The client or the user changed the file since. Only the wrapped
            // entries are taken back; everything else stays as it is now.
            original => {
                let mut value = match parse_client_json(&String::from_utf8_lossy(&current)) {
                    Ok(value) => value,
                    Err(error) => {
                        notes.push(format!(
                            "{} was left unchanged, it cannot be read: {error:#}",
                            path.display()
                        ));
                        left.push(file.clone());
                        continue;
                    }
                };
                if unwrap_entries(&mut value, &qat_home.join("wrap-proofs")) > 0 {
                    let mut out = serde_json::to_string_pretty(&value)
                        .context("encoding the unwrapped MCP configuration")?;
                    out.push('\n');
                    replace_file(&path, out.as_bytes())?;
                }
                let Some(original) = original else {
                    restored.push(path.display().to_string());
                    continue;
                };
                if serde_json::from_slice::<Value>(&original).is_ok() {
                    fs::remove_file(&backup)
                        .with_context(|| format!("removing backup {}", backup.display()))?;
                } else {
                    notes.push(format!(
                        "{} changed since wrap, so its comments could not be put back; they are in {}",
                        path.display(),
                        backup.display()
                    ));
                }
            }
        }
        restored.push(path.display().to_string());
    }
    let manifest_file = manifest_path(qat_home);
    if !left.is_empty() {
        store_manifest(
            qat_home,
            &WrapManifest {
                version: manifest.version,
                files: left,
            },
        )?;
    } else if manifest_file.exists() {
        fs::remove_file(&manifest_file)
            .with_context(|| format!("removing {}", manifest_file.display()))?;
    }
    Ok(WrapReport {
        action: "undo".to_string(),
        servers: Vec::new(),
        rewritten: Vec::new(),
        skipped: Vec::new(),
        restored,
        notes,
    })
}

/// Take back every entry that this QAT home wrapped, wherever it stands in the
/// file. Entries with their own `qat proxy` command are not ours and stay.
fn unwrap_entries(value: &mut Value, proof_dir: &Path) -> usize {
    match value {
        Value::Array(items) => items
            .iter_mut()
            .map(|item| unwrap_entries(item, proof_dir))
            .sum(),
        Value::Object(object) => {
            if unwrap_http_entry(object, proof_dir) {
                return 1;
            }
            if let Some((command, args)) = original_command(object, proof_dir) {
                object.insert("command".to_string(), command);
                object.insert("args".to_string(), Value::Array(args));
                return 1;
            }
            object
                .iter_mut()
                .map(|(_, item)| unwrap_entries(item, proof_dir))
                .sum()
        }
        _ => 0,
    }
}

/// The command and arguments an entry had before wrap, if wrap wrote it.
fn original_command(
    object: &serde_json::Map<String, Value>,
    proof_dir: &Path,
) -> Option<(Value, Vec<Value>)> {
    object.get("command")?.as_str()?;
    let args = object.get("args")?.as_array()?;
    if args.first()?.as_str() != Some("proxy") {
        return None;
    }
    let end = args.iter().position(|arg| arg.as_str() == Some("--"))?;
    let proof = args[..end]
        .iter()
        .position(|arg| arg.as_str() == Some("--proof-out"))?;
    let proof = Path::new(args[..end].get(proof + 1)?.as_str()?);
    if proof.parent() != Some(proof_dir) {
        return None;
    }
    let command = args.get(end + 1)?.clone();
    Some((command, args[end + 2..].to_vec()))
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Replace the content of a client file in one step, so that a client that
/// reads it at the same moment never sees half a file. Permissions stay, and a
/// link stays a link.
fn replace_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let real = fs::canonicalize(path).with_context(|| format!("resolving {}", path.display()))?;
    let mut temp = real.as_os_str().to_os_string();
    temp.push(".qat-wrap.tmp");
    let temp = PathBuf::from(temp);
    let swapped = fs::copy(&real, &temp)
        .and_then(|_| fs::write(&temp, bytes))
        .and_then(|()| fs::rename(&temp, &real));
    if swapped.is_ok() {
        return Ok(());
    }
    // Some programs keep the file open in a way that forbids the swap.
    let _ = fs::remove_file(&temp);
    fs::write(&real, bytes).with_context(|| format!("writing {}", path.display()))
}

fn manifest_path(qat_home: &Path) -> PathBuf {
    qat_home.join("wrap-manifest.json")
}

fn load_manifest(qat_home: &Path) -> Result<WrapManifest> {
    let path = manifest_path(qat_home);
    let raw = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))
}

fn store_manifest(qat_home: &Path, manifest: &WrapManifest) -> Result<()> {
    let path = manifest_path(qat_home);
    let mut encoded = serde_json::to_string_pretty(manifest)?;
    encoded.push('\n');
    fs::write(&path, encoded).with_context(|| format!("writing {}", path.display()))
}

fn backup_path(path: &Path) -> PathBuf {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".qat-wrap.bak");
    PathBuf::from(backup)
}

fn absolutize(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn sanitize(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "server".to_string()
    } else {
        out
    }
}

/// Parse client JSON, accepting JSONC comments and trailing commas.
pub fn parse_client_json(raw: &str) -> Result<Value> {
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let stripped = strip_jsonc(trimmed)?;
    serde_json::from_str(&stripped).context("client configuration is not valid JSON")
}

fn strip_jsonc(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escape = false;
    while i < bytes.len() {
        let byte = bytes[i];
        if in_string {
            out.push(byte);
            if escape {
                escape = false;
            } else if byte == b'\\' {
                escape = true;
            } else if byte == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            out.push(byte);
            i += 1;
            continue;
        }
        if byte == b'/' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if next == b'*' {
                i += 2;
                let mut closed = false;
                while i + 1 < bytes.len() {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    bail!("unterminated block comment in client configuration");
                }
                continue;
            }
        }
        out.push(byte);
        i += 1;
    }
    let text = String::from_utf8(out).context("client configuration is not valid UTF-8")?;
    Ok(strip_trailing_commas(&text))
}

fn strip_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(input.len());
    let mut in_string = false;
    let mut escape = false;
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if in_string {
            out.push(byte);
            if escape {
                escape = false;
            } else if byte == b'\\' {
                escape = true;
            } else if byte == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            out.push(byte);
            i += 1;
            continue;
        }
        if byte == b',' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'}' || bytes[j] == b']') {
                i += 1;
                continue;
            }
        }
        out.push(byte);
        i += 1;
    }
    String::from_utf8(out).expect("strip_trailing_commas copies UTF-8 bytes")
}

/// Two clients can read the same settings file; its servers count once.
fn server_count(servers: &[FoundServer]) -> String {
    let distinct = servers
        .iter()
        .map(|server| (&server.path, &server.scope, &server.name))
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    if distinct == servers.len() {
        return format!("{distinct} MCP server(s)");
    }
    format!(
        "{distinct} MCP server(s), listed {} times because several clients read the same file",
        servers.len()
    )
}

fn print_report(report: &WrapReport) {
    match report.action.as_str() {
        "list" => {
            if report.servers.is_empty() {
                println!("qat wrap: no MCP servers found in the known client configuration files.");
            } else {
                println!("qat wrap: {}", server_count(&report.servers));
                for server in &report.servers {
                    let detail = server
                        .command
                        .as_deref()
                        .or(server.url.as_deref())
                        .unwrap_or("-");
                    let flag = if server.already_wrapped {
                        "wrapped"
                    } else {
                        server.transport.as_str()
                    };
                    println!(
                        "  {}  {}  {}  {}  {}",
                        server.client, server.scope, server.name, flag, detail
                    );
                    println!("    {}", server.path);
                }
            }
        }
        "apply" => {
            if report.rewritten.is_empty() {
                println!("qat wrap: no MCP servers were rewritten.");
            } else {
                println!(
                    "qat wrap: rewrote {} server(s) to run through qat",
                    report.rewritten.len()
                );
                for item in &report.rewritten {
                    println!("  {item}");
                }
            }
            for item in &report.skipped {
                println!("  skipped: {item}");
            }
            println!("Undo with: qat wrap --undo");
        }
        "undo" => {
            if report.restored.is_empty() {
                println!("qat wrap: nothing was restored.");
            } else {
                println!("qat wrap: restored {} file(s)", report.restored.len());
                for path in &report.restored {
                    println!("  {path}");
                }
            }
        }
        other => println!("qat wrap: {other}"),
    }
    for note in &report.notes {
        eprintln!("qat wrap: {note}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("qat-wrap-{tag}-{nanos}"));
        fs::create_dir_all(&path).expect("temp");
        path
    }

    fn write(path: &Path, text: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(path, text).expect("write");
    }

    fn fixture_qat_bin() -> PathBuf {
        // Host-absolute path whose file name is qat / qat.exe, matching wrap detection.
        let name = if cfg!(windows) { "qat.exe" } else { "qat" };
        std::env::temp_dir().join("qat-wrap-fixture").join(name)
    }

    fn fixture_qat_bin_text() -> String {
        fixture_qat_bin().display().to_string()
    }

    fn args_for(home_cfg: &Path, qat_home: &Path, workspace: &Path, os: &str) -> WrapArgs {
        WrapArgs {
            list: false,
            undo: false,
            client: None,
            servers: Vec::new(),
            workspace: Some(workspace.to_path_buf()),
            home: Some(qat_home.to_path_buf()),
            qat_bin: Some(fixture_qat_bin()),
            deny_all: false,
            json: false,
            config_home: Some(home_cfg.to_path_buf()),
            config_os: Some(os.to_string()),
            config_appdata: Some(home_cfg.join("AppData").join("Roaming")),
        }
    }

    #[test]
    fn discovers_linux_macos_and_windows_paths() {
        let home = PathBuf::from("/home/dev");
        let workspace = PathBuf::from("/work/app");
        for (os, desktop_suffix, vscode_suffix) in [
            (
                ConfigOs::Linux,
                ".config/Claude/claude_desktop_config.json",
                ".config/Code/User/mcp.json",
            ),
            (
                ConfigOs::Macos,
                "Library/Application Support/Claude/claude_desktop_config.json",
                "Library/Application Support/Code/User/mcp.json",
            ),
            (
                ConfigOs::Windows,
                "AppData/Roaming/Claude/claude_desktop_config.json",
                "AppData/Roaming/Code/User/mcp.json",
            ),
        ] {
            let layout = WrapLayout {
                os,
                home: home.clone(),
                appdata: home.join("AppData").join("Roaming"),
                xdg_config: home.join(".config"),
                workspace: workspace.clone(),
                claude_config_dir: None,
                copilot_home: None,
            };
            let targets = discover_targets(&layout);
            let desktop = targets
                .iter()
                .find(|target| target.client == "claude-desktop")
                .expect("desktop");
            let vscode = targets
                .iter()
                .find(|target| target.client == "vscode" && target.scope == "user")
                .expect("vscode");
            let desktop_text = desktop.path.to_string_lossy().replace('\\', "/");
            let vscode_text = vscode.path.to_string_lossy().replace('\\', "/");
            assert!(
                desktop_text.ends_with(desktop_suffix),
                "{os:?} desktop path {desktop_text}"
            );
            assert!(
                vscode_text.ends_with(vscode_suffix),
                "{os:?} vscode path {vscode_text}"
            );
            assert!(targets
                .iter()
                .any(|target| target.path.ends_with(Path::new(".cursor").join("mcp.json"))));
            assert!(targets
                .iter()
                .any(|target| target.path.ends_with(".mcp.json")));
        }
    }

    #[test]
    fn wraps_plain_streamable_http_entries_and_undo_restores_them() {
        let root = temp_root("http-remote");
        let home_cfg = root.join("home");
        let workspace = root.join("work");
        let qat_home = root.join("qat-home");
        fs::create_dir_all(&workspace).unwrap();

        let cursor = home_cfg.join(".cursor").join("mcp.json");
        let cursor_original = r#"{
  "mcpServers": {
    "docs": { "url": "https://example.test/mcp" },
    "authed": { "url": "https://example.test/authed", "headers": { "Authorization": "Bearer secret" } },
    "legacy": { "type": "sse", "url": "https://example.test/sse" },
    "sock": { "type": "websocket", "url": "https://example.test/ws" }
  }
}"#;
        write(&cursor, cursor_original);
        let claude_code = home_cfg.join(".claude.json");
        write(
            &claude_code,
            r#"{
  "numStartups": 4,
  "mcpServers": {
    "remote-cc": { "type": "http", "url": "https://example.test/cc" }
  }
}"#,
        );
        let vscode = workspace.join(".vscode").join("mcp.json");
        write(
            &vscode,
            r#"{
  "servers": {
    "remote-vs": { "type": "http", "url": "https://example.test/vs" },
    "local": { "type": "stdio", "command": "npx", "args": ["srv"] }
  }
}"#,
        );
        let copilot = home_cfg.join(".copilot").join("mcp-config.json");
        write(
            &copilot,
            r#"{"mcpServers":{"remote-copilot":{"type":"http","url":"https://example.test/copilot"}}}"#,
        );

        let args = args_for(&home_cfg, &qat_home, &workspace, "linux");
        let report = execute_wrap(&args).expect("wrap");
        for name in ["docs", "remote-cc", "remote-vs", "remote-copilot"] {
            assert!(
                report.rewritten.iter().any(|item| item.ends_with(name)),
                "missing rewrite for {name}: {report:?}"
            );
        }
        for name in ["authed", "legacy", "sock"] {
            assert!(
                report.skipped.iter().any(|item| item.contains(name)),
                "missing skip for {name}: {report:?}"
            );
        }

        let cursor_after: Value =
            serde_json::from_str(&fs::read_to_string(&cursor).unwrap()).unwrap();
        let docs = &cursor_after["mcpServers"]["docs"];
        assert_eq!(docs["command"], fixture_qat_bin_text());
        assert_eq!(docs["args"][0], "proxy-http");
        assert_eq!(docs["args"][1], "--url");
        assert_eq!(docs["args"][2], "https://example.test/mcp");
        assert!(docs["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|arg| arg == "--auto-scope"));
        assert!(docs.get("url").is_none());
        assert!(docs.get("type").is_none());
        assert_eq!(
            cursor_after["mcpServers"]["authed"]["url"],
            "https://example.test/authed"
        );
        assert_eq!(
            cursor_after["mcpServers"]["authed"]["headers"]["Authorization"],
            "Bearer secret"
        );
        assert_eq!(cursor_after["mcpServers"]["legacy"]["type"], "sse");
        assert_eq!(
            cursor_after["mcpServers"]["legacy"]["url"],
            "https://example.test/sse"
        );
        assert_eq!(
            cursor_after["mcpServers"]["sock"]["url"],
            "https://example.test/ws"
        );

        let claude_after: Value =
            serde_json::from_str(&fs::read_to_string(&claude_code).unwrap()).unwrap();
        assert_eq!(claude_after["numStartups"], 4);
        assert_eq!(claude_after["mcpServers"]["remote-cc"]["type"], "stdio");
        assert_eq!(
            claude_after["mcpServers"]["remote-cc"]["command"],
            fixture_qat_bin_text()
        );
        assert_eq!(
            claude_after["mcpServers"]["remote-cc"]["args"][0],
            "proxy-http"
        );

        let vscode_after: Value =
            serde_json::from_str(&fs::read_to_string(&vscode).unwrap()).unwrap();
        assert_eq!(vscode_after["servers"]["remote-vs"]["type"], "stdio");
        assert_eq!(
            vscode_after["servers"]["remote-vs"]["command"],
            fixture_qat_bin_text()
        );
        assert_eq!(
            vscode_after["servers"]["local"]["command"],
            fixture_qat_bin_text()
        );
        assert_eq!(vscode_after["servers"]["local"]["type"], "stdio");

        let copilot_after: Value =
            serde_json::from_str(&fs::read_to_string(&copilot).unwrap()).unwrap();
        assert_eq!(
            copilot_after["mcpServers"]["remote-copilot"]["type"],
            "local"
        );
        assert_eq!(
            copilot_after["mcpServers"]["remote-copilot"]["command"],
            fixture_qat_bin_text()
        );

        // A second wrap recognizes `qat proxy-http` as already wrapped.
        let second = execute_wrap(&args).expect("second wrap");
        assert!(second.rewritten.is_empty(), "{second:?}");
        assert!(
            second
                .skipped
                .iter()
                .any(|item| item.contains("already wrapped")),
            "{second:?}"
        );

        // The client edits the file after wrap; undo reconstructs the HTTP
        // entry from the command line and keeps the later edit.
        let mut edited: Value =
            serde_json::from_str(&fs::read_to_string(&claude_code).unwrap()).unwrap();
        edited["numStartups"] = json!(9);
        write(&claude_code, &edited.to_string());
        let mut undo = args.clone();
        undo.undo = true;
        let undone = execute_wrap(&undo).expect("undo");
        assert!(!undone.restored.is_empty());
        let restored: Value =
            serde_json::from_str(&fs::read_to_string(&claude_code).unwrap()).unwrap();
        assert_eq!(
            restored,
            json!({
                "numStartups": 9,
                "mcpServers": {"remote-cc": {"type": "http", "url": "https://example.test/cc"}}
            })
        );
        // Files nobody touched after wrap get their exact original bytes back.
        assert_eq!(fs::read_to_string(&cursor).unwrap(), cursor_original);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wraps_stdio_servers_and_undo_restores_original_bytes() {
        let root = temp_root("roundtrip");
        let home_cfg = root.join("home");
        let workspace = root.join("work");
        let qat_home = root.join("qat-home");
        fs::create_dir_all(&workspace).unwrap();
        let desktop = home_cfg
            .join(".config")
            .join("Claude")
            .join("claude_desktop_config.json");
        let original = r#"{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "server-filesystem", "/tmp"],
      "env": { "TOKEN": "keep-me" }
    },
    "remote": {
      "url": "https://example.test/mcp"
    }
  },
  "preferences": { "keep": true }
}
"#;
        write(&desktop, original);
        let cursor = workspace.join(".cursor").join("mcp.json");
        write(
            &cursor,
            r#"{"mcpServers":{"docs":{"command":"python","args":["server.py"]}}}"#,
        );
        let vscode = workspace.join(".vscode").join("mcp.json");
        write(
            &vscode,
            "{\n  // local harness\n  \"servers\": {\n    \"play\": { \"type\": \"stdio\", \"command\": \"npx\", \"args\": [\"-y\", \"playwright\"], },\n  },\n}\n",
        );
        let claude_code = home_cfg.join(".claude.json");
        write(
            &claude_code,
            r#"{
  "numStartups": 4,
  "mcpServers": {
    "user-tool": { "command": "node", "args": ["user.js"] }
  },
  "projects": {
    "/work/app": {
      "mcpServers": {
        "local-tool": { "type": "stdio", "command": "python", "args": ["local.py"] }
      }
    }
  }
}"#,
        );

        let args = args_for(&home_cfg, &qat_home, &workspace, "linux");
        let report = execute_wrap(&args).expect("wrap");
        assert!(
            report.rewritten.iter().any(|item| item.contains("files")),
            "{report:?}"
        );
        assert!(
            report.rewritten.iter().any(|item| item.contains("remote")),
            "{report:?}"
        );

        let wrapped: Value = serde_json::from_str(&fs::read_to_string(&desktop).unwrap()).unwrap();
        let files = &wrapped["mcpServers"]["files"];
        assert_eq!(files["command"], fixture_qat_bin_text());
        assert_eq!(files["env"]["TOKEN"], "keep-me");
        assert_eq!(files["args"][0], "proxy");
        assert_eq!(files["args"][1], "--auto-scope");
        let args_list: Vec<&str> = files["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert!(args_list.contains(&"--proof-out"));
        assert!(args_list.contains(&"npx"));
        assert!(args_list.contains(&"server-filesystem"));
        assert_eq!(
            wrapped["mcpServers"]["remote"]["command"],
            fixture_qat_bin_text()
        );
        assert_eq!(wrapped["mcpServers"]["remote"]["args"][0], "proxy-http");
        assert_eq!(wrapped["mcpServers"]["remote"]["args"][1], "--url");
        assert_eq!(
            wrapped["mcpServers"]["remote"]["args"][2],
            "https://example.test/mcp"
        );
        assert!(wrapped["mcpServers"]["remote"].get("url").is_none());
        assert_eq!(wrapped["preferences"]["keep"], true);
        assert!(
            desktop
                .with_file_name("claude_desktop_config.json.qat-wrap.bak")
                .exists()
                || PathBuf::from(format!("{}.qat-wrap.bak", desktop.display())).exists()
        );

        let vscode_wrapped: Value =
            serde_json::from_str(&fs::read_to_string(&vscode).expect("vscode rewritten as JSON"))
                .expect("json");
        assert_eq!(
            vscode_wrapped["servers"]["play"]["command"],
            fixture_qat_bin_text()
        );
        assert_eq!(vscode_wrapped["servers"]["play"]["type"], "stdio");

        let claude_wrapped: Value =
            serde_json::from_str(&fs::read_to_string(&claude_code).unwrap()).unwrap();
        assert_eq!(claude_wrapped["numStartups"], 4);
        assert_eq!(
            claude_wrapped["projects"]["/work/app"]["mcpServers"]["local-tool"]["command"],
            fixture_qat_bin_text()
        );

        let second = execute_wrap(&args).expect("second wrap");
        assert!(second.rewritten.is_empty(), "{second:?}");
        assert!(second
            .skipped
            .iter()
            .any(|item| item.contains("already wrapped")));

        let mut undo = args.clone();
        undo.undo = true;
        let undone = execute_wrap(&undo).expect("undo");
        assert!(!undone.restored.is_empty());
        assert_eq!(fs::read_to_string(&desktop).unwrap(), original);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn undo_keeps_what_was_changed_after_wrap() {
        let root = temp_root("undo-later-edits");
        let home_cfg = root.join("home");
        let workspace = root.join("work");
        let qat_home = root.join("qat-home");
        fs::create_dir_all(&workspace).unwrap();
        let state = home_cfg.join(".claude.json");
        write(
            &state,
            r#"{"numStartups":4,"mcpServers":{"a":{"command":"node","args":["a.js","--","x"]},"own":{"command":"qat","args":["proxy","--auto-scope","--","node","own.js"]}}}"#,
        );
        let args = args_for(&home_cfg, &qat_home, &workspace, "linux");
        execute_wrap(&args).expect("wrap");

        // The client goes on writing to its file, and the user adds a server.
        let mut value: Value = serde_json::from_str(&fs::read_to_string(&state).unwrap()).unwrap();
        value["numStartups"] = json!(9);
        value["mcpServers"]["b"] = json!({"command": "python", "args": ["b.py"]});
        write(&state, &value.to_string());
        let report = execute_wrap(&args).expect("second wrap");
        assert_eq!(report.rewritten.len(), 1, "{report:?}");

        let mut undo = args.clone();
        undo.undo = true;
        let report = execute_wrap(&undo).expect("undo");
        assert_eq!(report.restored.len(), 1, "{report:?}");
        let after: Value = serde_json::from_str(&fs::read_to_string(&state).unwrap()).unwrap();
        assert_eq!(
            after,
            json!({"numStartups": 9, "mcpServers": {
                "a": {"command": "node", "args": ["a.js", "--", "x"]},
                "own": {"command": "qat", "args": ["proxy", "--auto-scope", "--", "node", "own.js"]},
                "b": {"command": "python", "args": ["b.py"]}
            }})
        );
        assert!(!backup_path(&state).exists());
        assert!(!manifest_path(&qat_home).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn undo_does_not_touch_a_file_it_cannot_read_and_can_be_repeated() {
        let root = temp_root("undo-broken");
        let home_cfg = root.join("home");
        let workspace = root.join("work");
        let qat_home = root.join("qat-home");
        fs::create_dir_all(&workspace).unwrap();
        let state = home_cfg.join(".claude.json");
        write(
            &state,
            r#"{"mcpServers":{"a":{"command":"node","args":["a.js"]}}}"#,
        );
        let args = args_for(&home_cfg, &qat_home, &workspace, "linux");
        execute_wrap(&args).expect("wrap");
        let wrapped = fs::read_to_string(&state).unwrap();
        write(&state, &wrapped[..wrapped.len() / 2]);

        let mut undo = args.clone();
        undo.undo = true;
        let report = execute_wrap(&undo).expect("undo");
        assert!(report.restored.is_empty(), "{report:?}");
        assert_eq!(
            fs::read_to_string(&state).unwrap(),
            &wrapped[..wrapped.len() / 2]
        );
        assert!(backup_path(&state).exists());

        write(&state, &wrapped);
        let report = execute_wrap(&undo).expect("second undo");
        assert_eq!(report.restored.len(), 1, "{report:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn the_backup_is_as_private_as_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("private");
        let home_cfg = root.join("home");
        let workspace = root.join("work");
        fs::create_dir_all(&workspace).unwrap();
        let state = home_cfg.join(".claude.json");
        write(
            &state,
            r#"{"mcpServers":{"a":{"command":"node","env":{"TOKEN":"x"}}}}"#,
        );
        fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
        let args = args_for(&home_cfg, &root.join("qat-home"), &workspace, "linux");
        execute_wrap(&args).expect("wrap");
        for path in [&state, &backup_path(&state)] {
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", path.display());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn macos_and_windows_layouts_wrap_their_desktop_config() {
        for os in ["macos", "windows"] {
            let root = temp_root(os);
            let home_cfg = root.join("home");
            let workspace = root.join("work");
            let qat_home = root.join("qat-home");
            fs::create_dir_all(&workspace).unwrap();
            let layout_home = home_cfg.clone();
            let desktop = if os == "macos" {
                layout_home
                    .join("Library")
                    .join("Application Support")
                    .join("Claude")
                    .join("claude_desktop_config.json")
            } else {
                layout_home
                    .join("AppData")
                    .join("Roaming")
                    .join("Claude")
                    .join("claude_desktop_config.json")
            };
            write(
                &desktop,
                r#"{"mcpServers":{"files":{"command":"npx","args":["-y","srv"]}}}"#,
            );
            let args = args_for(&home_cfg, &qat_home, &workspace, os);
            let report = execute_wrap(&args).expect("wrap");
            assert_eq!(report.rewritten.len(), 1, "{os}: {report:?}");
            let wrapped: Value =
                serde_json::from_str(&fs::read_to_string(&desktop).unwrap()).unwrap();
            assert_eq!(
                wrapped["mcpServers"]["files"]["command"],
                fixture_qat_bin_text()
            );
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn jsonc_comments_and_trailing_commas_are_accepted() {
        let parsed = parse_client_json(
            "{\n  // comment\n  \"servers\": { \"a\": { \"command\": \"x\", }, },\n}\n",
        )
        .expect("jsonc");
        assert_eq!(parsed["servers"]["a"]["command"], "x");
    }

    #[test]
    fn deny_all_omits_auto_scope() {
        let root = temp_root("deny");
        let home_cfg = root.join("home");
        let workspace = root.join("work");
        let qat_home = root.join("qat-home");
        fs::create_dir_all(&workspace).unwrap();
        let desktop = home_cfg.join(".cursor").join("mcp.json");
        write(
            &desktop,
            r#"{"mcpServers":{"docs":{"command":"python","args":["s.py"]},"remote":{"url":"https://example.test/mcp"}}}"#,
        );
        let mut args = args_for(&home_cfg, &qat_home, &workspace, "linux");
        args.deny_all = true;
        args.client = Some("cursor".to_string());
        execute_wrap(&args).expect("wrap");
        let wrapped: Value = serde_json::from_str(&fs::read_to_string(&desktop).unwrap()).unwrap();
        let args_list: Vec<&str> = wrapped["mcpServers"]["docs"]["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert!(!args_list.contains(&"--auto-scope"));
        assert!(args_list.contains(&"proxy"));
        let remote_args: Vec<&str> = wrapped["mcpServers"]["remote"]["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert_eq!(remote_args[0], "proxy-http");
        assert!(remote_args.contains(&"https://example.test/mcp"));
        assert!(!remote_args.contains(&"--auto-scope"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn list_does_not_change_files() {
        let root = temp_root("list");
        let home_cfg = root.join("home");
        let workspace = root.join("work");
        let qat_home = root.join("qat-home");
        fs::create_dir_all(&workspace).unwrap();
        let desktop = home_cfg
            .join(".config")
            .join("Claude")
            .join("claude_desktop_config.json");
        let original = r#"{"mcpServers":{"files":{"command":"npx","args":["srv"]}}}"#;
        write(&desktop, original);
        let mut args = args_for(&home_cfg, &qat_home, &workspace, "linux");
        args.list = true;
        let report = execute_wrap(&args).expect("list");
        assert_eq!(report.action, "list");
        assert_eq!(report.servers.len(), 1);
        assert_eq!(server_count(&report.servers), "1 MCP server(s)");
        let mut twice = report.servers.clone();
        twice.push(FoundServer {
            client: "another".to_string(),
            ..twice[0].clone()
        });
        assert!(server_count(&twice).starts_with("1 MCP server(s), listed 2 times"));
        assert_eq!(fs::read_to_string(&desktop).unwrap(), original);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn jsonc_rewrite_preserves_non_ascii_text() {
        let parsed = parse_client_json(
            "{\n  // تعليق\n  \"mcpServers\": { \"ملفات\": { \"command\": \"خادم\", \"env\": { \"NOTE\": \"قيمة\" }, }, },\n}\n",
        )
        .expect("utf-8 jsonc");
        assert_eq!(parsed["mcpServers"]["ملفات"]["command"], "خادم");
        assert_eq!(parsed["mcpServers"]["ملفات"]["env"]["NOTE"], "قيمة");
    }

    #[test]
    fn proof_paths_differ_when_server_names_sanitize_alike() {
        let left = proof_file_name("cursor", "user", "a/b");
        let right = proof_file_name("cursor", "user", "a:b");
        assert_ne!(left, right);
        assert!(left.ends_with(".qat-proof"));
        assert!(right.ends_with(".qat-proof"));
    }

    #[test]
    fn copilot_client_wraps_workspace_and_github_mcp_files() {
        let root = temp_root("copilot");
        let home_cfg = root.join("home");
        let workspace = root.join("work");
        let qat_home = root.join("qat-home");
        fs::create_dir_all(workspace.join(".git")).unwrap();
        let project = workspace.join(".mcp.json");
        let shared = workspace.join(".github").join("mcp.json");
        write(
            &project,
            r#"{"files":{"type":"local","command":"npx","args":["srv"]}}"#,
        );
        write(
            &shared,
            r#"{"mcpServers":{"docs":{"command":"python","args":["s.py"]}}}"#,
        );
        let mut args = args_for(&home_cfg, &qat_home, &workspace, "linux");
        args.client = Some("copilot".to_string());
        let report = execute_wrap(&args).expect("wrap copilot");
        assert_eq!(report.rewritten.len(), 2, "{report:?}");
        let project_wrapped: Value =
            serde_json::from_str(&fs::read_to_string(&project).unwrap()).unwrap();
        let shared_wrapped: Value =
            serde_json::from_str(&fs::read_to_string(&shared).unwrap()).unwrap();
        assert_eq!(project_wrapped["files"]["command"], fixture_qat_bin_text());
        assert_eq!(
            shared_wrapped["mcpServers"]["docs"]["command"],
            fixture_qat_bin_text()
        );
        let _ = fs::remove_dir_all(&root);
    }
}
