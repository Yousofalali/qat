//! Extracted capability inventory for Claude Code plugin layouts.
//!
//! The inventory is declared in the signed manifest and re-extracted from the
//! bytes on disk during verification. Any difference fails closed.
//!
//! Extracted from a directory tree:
//! * `.claude-plugin/plugin.json` — plugin name, optional version, inline
//!   `mcpServers`, and inline `hooks`.
//! * `.mcp.json` — `mcpServers` at the plugin root.
//! * `hooks/hooks.json` — hook groups keyed by event name.
//! * `skills/<name>/SKILL.md` — one entry per skill.
//! * `commands/**` — every file below `commands/`.
//! * `bin/**` — every file below `bin/` (treated as executables regardless of
//!   filesystem mode bits, so the inventory is identical on Windows and Unix).
//!
//! MCP server inventory records capability-relevant fields only: name, source
//! file, `type`, `command`, `args`, `url`, and the sorted names of `env` keys.
//! Environment values are deliberately not copied into the signed manifest.
//! Hook inventory records the event, matcher, hook `type`, `command`, `args`
//! and `prompt`. Malformed declarations are an error, not an empty inventory.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::ProvenanceError;

/// Relative path of the Claude plugin manifest.
pub const PLUGIN_MANIFEST_PATH: &str = ".claude-plugin/plugin.json";
/// Relative path of the root MCP server declaration.
pub const MCP_JSON_PATH: &str = ".mcp.json";
/// Relative path of the plugin hooks declaration.
pub const HOOKS_PATH: &str = "hooks/hooks.json";

fn cap_err(path: &str, reason: impl Into<String>) -> ProvenanceError {
    ProvenanceError::Capability {
        path: path.to_string(),
        reason: reason.into(),
    }
}

/// Declared plugin metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginCapability {
    /// Relative path of `.claude-plugin/plugin.json`.
    pub path: String,
    /// Required `name` from the plugin manifest.
    pub name: String,
    /// Optional `version` from the plugin manifest.
    pub version: Option<String>,
}

/// One extracted skill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillCapability {
    /// Relative path of the `SKILL.md` file.
    pub path: String,
    /// Skill directory name (`skills/<name>/SKILL.md`).
    pub name: String,
}

/// One hook entry declared by a plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookCapability {
    /// Hook event name, e.g. `PreToolUse`.
    pub event: String,
    /// Optional matcher for the hook group.
    pub matcher: Option<String>,
    /// Hook type, e.g. `command` or `prompt`.
    pub kind: Option<String>,
    /// Shell command executed by the hook.
    pub command: Option<String>,
    /// Optional argument vector for the hook command.
    pub args: Option<Vec<String>>,
    /// Prompt text for a prompt-type hook.
    pub prompt: Option<String>,
}

/// Hooks declared by one source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksSource {
    /// Relative path of the declaring file.
    pub path: String,
    /// Hook entries in declaration order (events sorted by name).
    pub entries: Vec<HookCapability>,
}

/// All hook declarations found in the tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksInventory {
    /// One entry per declaring source, in a deterministic order.
    pub sources: Vec<HooksSource>,
}

/// One declared MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerCapability {
    /// Server name (key in `mcpServers`).
    pub name: String,
    /// Relative path of the declaring file.
    pub source: String,
    /// Transport `type` field, when declared.
    pub kind: Option<String>,
    /// Command for a stdio server, when declared.
    pub command: Option<String>,
    /// Arguments for a stdio server, when declared.
    pub args: Option<Vec<String>>,
    /// URL for an HTTP/SSE server, when declared.
    pub url: Option<String>,
    /// Sorted names (never values) of environment variables declared for the server.
    pub env_keys: Vec<String>,
}

/// The full capability inventory covered by the manifest signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    /// Plugin metadata, when `.claude-plugin/plugin.json` exists.
    pub plugin: Option<PluginCapability>,
    /// Hook inventory, when any hook declaration exists.
    pub hooks: Option<HooksInventory>,
    /// Skills discovered under `skills/*/SKILL.md`, sorted by path.
    pub skills: Vec<SkillCapability>,
    /// Every file below `commands/`, sorted by path.
    pub commands: Vec<String>,
    /// MCP servers from `.claude-plugin/plugin.json` and `.mcp.json`.
    pub mcp_servers: Vec<McpServerCapability>,
    /// Every file below `bin/`, sorted by path.
    pub executables: Vec<String>,
}

fn parse_json_file(
    files: &BTreeMap<String, Vec<u8>>,
    path: &str,
) -> Result<Option<Value>, ProvenanceError> {
    let Some(bytes) = files.get(path) else {
        return Ok(None);
    };
    serde_json::from_slice(bytes)
        .map(Some)
        .map_err(|error| cap_err(path, format!("not valid JSON: {error}")))
}

fn optional_string(
    object: &Map<String, Value>,
    key: &str,
    path: &str,
    context: &str,
) -> Result<Option<String>, ProvenanceError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(cap_err(path, format!("{context}.{key} must be a string"))),
    }
}

fn optional_string_array(
    object: &Map<String, Value>,
    key: &str,
    path: &str,
    context: &str,
) -> Result<Option<Vec<String>>, ProvenanceError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut values = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                let text = item.as_str().ok_or_else(|| {
                    cap_err(path, format!("{context}.{key}[{index}] must be a string"))
                })?;
                values.push(text.to_string());
            }
            Ok(Some(values))
        }
        Some(_) => Err(cap_err(path, format!("{context}.{key} must be an array"))),
    }
}

fn collect_mcp_servers(
    source: &str,
    value: &Value,
    out: &mut Vec<McpServerCapability>,
) -> Result<(), ProvenanceError> {
    let servers = value
        .as_object()
        .ok_or_else(|| cap_err(source, "mcpServers must be an object"))?;
    let mut names: Vec<&String> = servers.keys().collect();
    names.sort();
    for name in names {
        let context = format!("mcpServers.{name}");
        let definition = servers[name]
            .as_object()
            .ok_or_else(|| cap_err(source, format!("{context} must be an object")))?;
        let env_keys = match definition.get("env") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Object(env)) => {
                let mut keys: Vec<String> = env.keys().cloned().collect();
                keys.sort();
                keys
            }
            Some(_) => return Err(cap_err(source, format!("{context}.env must be an object"))),
        };
        out.push(McpServerCapability {
            name: name.clone(),
            source: source.to_string(),
            kind: optional_string(definition, "type", source, &context)?,
            command: optional_string(definition, "command", source, &context)?,
            args: optional_string_array(definition, "args", source, &context)?,
            url: optional_string(definition, "url", source, &context)?,
            env_keys,
        });
    }
    Ok(())
}

fn parse_hooks_value(path: &str, value: &Value) -> Result<Vec<HookCapability>, ProvenanceError> {
    let events = value
        .as_object()
        .ok_or_else(|| cap_err(path, "hooks must be an object keyed by event"))?;
    let mut event_names: Vec<&String> = events.keys().collect();
    event_names.sort();
    let mut entries = Vec::new();
    for event in event_names {
        let context = format!("hooks.{event}");
        let groups = events[event]
            .as_array()
            .ok_or_else(|| cap_err(path, format!("{context} must be an array")))?;
        for (group_index, group) in groups.iter().enumerate() {
            let group_context = format!("{context}[{group_index}]");
            let group_object = group
                .as_object()
                .ok_or_else(|| cap_err(path, format!("{group_context} must be an object")))?;
            let matcher = optional_string(group_object, "matcher", path, &group_context)?;
            let hooks = group_object
                .get("hooks")
                .and_then(Value::as_array)
                .ok_or_else(|| cap_err(path, format!("{group_context}.hooks must be an array")))?;
            for (hook_index, hook) in hooks.iter().enumerate() {
                let hook_context = format!("{group_context}.hooks[{hook_index}]");
                let hook_object = hook
                    .as_object()
                    .ok_or_else(|| cap_err(path, format!("{hook_context} must be an object")))?;
                entries.push(HookCapability {
                    event: event.clone(),
                    matcher: matcher.clone(),
                    kind: optional_string(hook_object, "type", path, &hook_context)?,
                    command: optional_string(hook_object, "command", path, &hook_context)?,
                    args: optional_string_array(hook_object, "args", path, &hook_context)?,
                    prompt: optional_string(hook_object, "prompt", path, &hook_context)?,
                });
            }
        }
    }
    Ok(entries)
}

/// Extract the capability inventory from the complete set of files in a tree.
///
/// `files` must contain every included file keyed by its relative `/` path.
/// Malformed capability declarations fail with [`ProvenanceError::Capability`].
pub fn extract_capabilities(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Capabilities, ProvenanceError> {
    let plugin_value = parse_json_file(files, PLUGIN_MANIFEST_PATH)?;
    let mut plugin = None;
    if let Some(value) = &plugin_value {
        let object = value
            .as_object()
            .ok_or_else(|| cap_err(PLUGIN_MANIFEST_PATH, "plugin manifest must be an object"))?;
        let name = object
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| {
                cap_err(
                    PLUGIN_MANIFEST_PATH,
                    "plugin manifest requires a non-empty string name",
                )
            })?;
        let version = optional_string(object, "version", PLUGIN_MANIFEST_PATH, "plugin")?;
        plugin = Some(PluginCapability {
            path: PLUGIN_MANIFEST_PATH.to_string(),
            name: name.to_string(),
            version,
        });
    }

    let mut mcp_servers = Vec::new();
    if let Some(Value::Object(object)) = &plugin_value {
        if let Some(servers) = object.get("mcpServers") {
            collect_mcp_servers(PLUGIN_MANIFEST_PATH, servers, &mut mcp_servers)?;
        }
    }
    if let Some(value) = parse_json_file(files, MCP_JSON_PATH)? {
        let object = value
            .as_object()
            .ok_or_else(|| cap_err(MCP_JSON_PATH, "MCP config must be an object"))?;
        let servers = object
            .get("mcpServers")
            .ok_or_else(|| cap_err(MCP_JSON_PATH, "MCP config requires an mcpServers object"))?;
        collect_mcp_servers(MCP_JSON_PATH, servers, &mut mcp_servers)?;
    }
    mcp_servers.sort_by(|left, right| {
        (left.source.as_str(), left.name.as_str())
            .cmp(&(right.source.as_str(), right.name.as_str()))
    });

    let mut hook_sources = Vec::new();
    if let Some(Value::Object(object)) = &plugin_value {
        if let Some(hooks) = object.get("hooks") {
            hook_sources.push(HooksSource {
                path: PLUGIN_MANIFEST_PATH.to_string(),
                entries: parse_hooks_value(PLUGIN_MANIFEST_PATH, hooks)?,
            });
        }
    }
    if let Some(value) = parse_json_file(files, HOOKS_PATH)? {
        let hooks_value = match &value {
            Value::Object(object) if object.contains_key("hooks") => &object["hooks"],
            other => other,
        };
        hook_sources.push(HooksSource {
            path: HOOKS_PATH.to_string(),
            entries: parse_hooks_value(HOOKS_PATH, hooks_value)?,
        });
    }
    let hooks = if hook_sources.is_empty() {
        None
    } else {
        Some(HooksInventory {
            sources: hook_sources,
        })
    };

    let mut skills = Vec::new();
    let mut commands = Vec::new();
    let mut executables = Vec::new();
    for path in files.keys() {
        let components: Vec<&str> = path.split('/').collect();
        if components.len() == 3 && components[0] == "skills" && components[2] == "SKILL.md" {
            skills.push(SkillCapability {
                path: path.clone(),
                name: components[1].to_string(),
            });
        }
        if components.len() > 1 && components[0] == "commands" {
            commands.push(path.clone());
        }
        if components.len() > 1 && components[0] == "bin" {
            executables.push(path.clone());
        }
    }

    Ok(Capabilities {
        plugin,
        hooks,
        skills,
        commands,
        mcp_servers,
        executables,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn files(entries: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
        entries
            .iter()
            .map(|(path, content)| (path.to_string(), content.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn extracts_plugin_hooks_skills_commands_mcp_and_bin() {
        let tree = files(&[
            (
                ".claude-plugin/plugin.json",
                r#"{
                    "name": "demo-plugin",
                    "version": "1.2.3",
                    "mcpServers": {
                        "inline": {"type": "stdio", "command": "node", "args": ["srv.js"], "env": {"TOKEN": "secret", "B": "x"}}
                    }
                }"#,
            ),
            (
                ".mcp.json",
                r#"{"mcpServers": {"remote": {"type": "http", "url": "https://example.test/mcp"}}}"#,
            ),
            (
                "hooks/hooks.json",
                r#"{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "bash hooks/check.sh"}]}], "Stop": [{"hooks": [{"type": "prompt", "prompt": "review"}]}]}}"#,
            ),
            ("skills/review/SKILL.md", "# Review"),
            ("skills/other/SKILL.md", "# Other"),
            ("skills/other/notes.txt", "notes"),
            ("commands/review.md", "review"),
            ("commands/nested/deep.md", "deep"),
            ("bin/run.sh", "#!/bin/sh"),
            ("README.md", "readme"),
        ])
        .into_iter()
        .collect();
        // Ensure insertion order does not affect extraction.
        let capabilities = extract_capabilities(&tree).expect("extract");
        let plugin = capabilities.plugin.as_ref().expect("plugin");
        assert_eq!(plugin.name, "demo-plugin");
        assert_eq!(plugin.version.as_deref(), Some("1.2.3"));
        assert_eq!(
            capabilities.commands,
            vec!["commands/nested/deep.md", "commands/review.md"]
        );
        assert_eq!(capabilities.executables, vec!["bin/run.sh"]);
        assert_eq!(
            capabilities
                .skills
                .iter()
                .map(|skill| (skill.path.as_str(), skill.name.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("skills/other/SKILL.md", "other"),
                ("skills/review/SKILL.md", "review")
            ]
        );
        assert_eq!(capabilities.mcp_servers.len(), 2);
        let inline = &capabilities.mcp_servers[0];
        assert_eq!(inline.source, ".claude-plugin/plugin.json");
        assert_eq!(inline.name, "inline");
        assert_eq!(inline.kind.as_deref(), Some("stdio"));
        assert_eq!(inline.command.as_deref(), Some("node"));
        assert_eq!(inline.args.as_deref(), Some(&["srv.js".to_string()][..]));
        assert_eq!(inline.env_keys, vec!["B", "TOKEN"]);
        let remote = &capabilities.mcp_servers[1];
        assert_eq!(remote.source, ".mcp.json");
        assert_eq!(remote.name, "remote");
        assert_eq!(remote.url.as_deref(), Some("https://example.test/mcp"));
        let hooks = capabilities.hooks.as_ref().expect("hooks");
        assert_eq!(hooks.sources.len(), 1);
        let entries = &hooks.sources[0].entries;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].event, "PreToolUse");
        assert_eq!(entries[0].matcher.as_deref(), Some("Bash"));
        assert_eq!(entries[0].command.as_deref(), Some("bash hooks/check.sh"));
        assert_eq!(entries[1].event, "Stop");
        assert_eq!(entries[1].prompt.as_deref(), Some("review"));

        // Values of env vars never appear in the serialized inventory.
        let serialized = serde_json::to_string(&capabilities).expect("json");
        assert!(!serialized.contains("secret"));
        assert!(serialized.contains("env_keys"));
    }

    #[test]
    fn inline_plugin_hooks_and_bare_event_map_hooks_are_supported() {
        let tree = files(&[
            (
                ".claude-plugin/plugin.json",
                r#"{"name": "inline-hooks", "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo hi"}]}]}}"#,
            ),
            (
                "hooks/hooks.json",
                r#"{"PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "echo pre"}]}]}"#,
            ),
        ]);
        let capabilities = extract_capabilities(&tree).expect("extract");
        let hooks = capabilities.hooks.expect("hooks");
        assert_eq!(hooks.sources.len(), 2);
        assert_eq!(hooks.sources[0].path, ".claude-plugin/plugin.json");
        assert_eq!(hooks.sources[0].entries[0].event, "SessionStart");
        assert_eq!(hooks.sources[1].path, "hooks/hooks.json");
        assert_eq!(hooks.sources[1].entries[0].event, "PreToolUse");
    }

    #[test]
    fn generic_directories_have_an_empty_inventory() {
        let tree = files(&[("README.md", "hello")]);
        let capabilities = extract_capabilities(&tree).expect("extract");
        assert_eq!(
            capabilities,
            Capabilities {
                plugin: None,
                hooks: None,
                skills: vec![],
                commands: vec![],
                mcp_servers: vec![],
                executables: vec![],
            }
        );
        assert_eq!(
            serde_json::to_value(&capabilities).expect("json"),
            json!({
                "plugin": null,
                "hooks": null,
                "skills": [],
                "commands": [],
                "mcp_servers": [],
                "executables": [],
            })
        );
    }

    #[test]
    fn malformed_capability_declarations_fail_closed() {
        for (path, content) in [
            (".claude-plugin/plugin.json", "{not json"),
            (".claude-plugin/plugin.json", r#"{"version": "1.0.0"}"#),
            (
                ".claude-plugin/plugin.json",
                r#"{"name": "x", "mcpServers": {"srv": {"command": 7}}}"#,
            ),
            (".mcp.json", r#"{"servers": {}}"#),
            (
                "hooks/hooks.json",
                r#"{"hooks": {"PreToolUse": [{"hooks": "not-an-array"}]}}"#,
            ),
            (
                "hooks/hooks.json",
                r#"{"hooks": {"PreToolUse": [{"hooks": [{"command": 3}]}]}}"#,
            ),
        ] {
            let tree = files(&[(path, content)]);
            let error = extract_capabilities(&tree).expect_err(content);
            assert!(
                matches!(error, ProvenanceError::Capability { .. }),
                "unexpected error for {content}: {error}"
            );
        }
    }
}
