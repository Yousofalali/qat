# `qat wrap`

`qat wrap` finds MCP servers already configured in common agent clients and
rewrites each chosen **stdio** server so the client launches `qat proxy`
instead of the original command. Each rewritten server gets its own
`--proof-out` path. The original file bytes are saved beside the file, and
`qat wrap --undo` restores them.

This is a configuration rewrite. It is not a sandbox, and it does not see
tools the client runs itself.

## One command

```sh
qat wrap --list
qat wrap
qat wrap --undo
```

`qat wrap` with no flags applies the rewrite. `--list` only reports.
`--undo` restores every file named in the wrap manifest.

Restart the client after wrap or undo.

## What gets rewritten

For a stdio entry such as:

```json
{ "command": "npx", "args": ["-y", "some-mcp-server"], "env": { "TOKEN": "..." } }
```

wrap writes the same `env` (and any other original keys) and replaces the
launch with:

```text
<absolute path to this qat binary> proxy --auto-scope --workspace <workspace> --home <qat home> --proof-out <qat home>/wrap-proofs/<client>-<scope>-<server>-<hash>.qat-proof -- npx -y some-mcp-server
```

`--auto-scope` is the default so a wrapped read/list/recon server still works.
`--deny-all` omits `--auto-scope`, and then every `tools/call` is denied until
you add a scope grant by editing the rewritten args.

The proof file name ends with a short hash of the client, scope, and server
name, so two names that sanitize to the same text still get different paths.
A later session of the same server overwrites that proof file. Copy the proof
if you need to keep it.

## Clients and files

Paths below are the ones this command searches. They follow the vendors'
published MCP configuration docs as of December 2026.

| Client | Scope | File | Server map |
| --- | --- | --- | --- |
| Claude Desktop | user | macOS `~/Library/Application Support/Claude/claude_desktop_config.json`; Windows `%APPDATA%\Claude\claude_desktop_config.json`; Linux `~/.config/Claude/claude_desktop_config.json` | `mcpServers` |
| Claude Code | user and local | `~/.claude.json`, or `$CLAUDE_CONFIG_DIR/.claude.json` when that variable is set | `mcpServers` and `projects.<path>.mcpServers` |
| Claude Code | project | `<workspace>/.mcp.json` | `mcpServers` |
| Cursor | user | `~/.cursor/mcp.json` | `mcpServers` |
| Cursor | project | `<workspace>/.cursor/mcp.json` | `mcpServers` |
| VS Code Local harness | user | macOS `~/Library/Application Support/Code/User/mcp.json`; Windows `%APPDATA%\Code\User\mcp.json`; Linux `~/.config/Code/User/mcp.json` | `servers` |
| VS Code Local harness | project | `<workspace>/.vscode/mcp.json` | `servers` |
| GitHub Copilot | user | `$COPILOT_HOME/mcp-config.json`, or `~/.copilot/mcp-config.json` | `mcpServers` |
| GitHub Copilot | project | `<workspace>/.mcp.json` and each parent up to the Git root | `mcpServers`, or a bare top-level server map |
| GitHub Copilot | repository | `<workspace>/.github/mcp.json` and each parent up to the Git root | `mcpServers`, or a bare top-level server map |
| Gemini CLI | user | `~/.gemini/settings.json` | `mcpServers` |

`<workspace>` is `--workspace`, or the current directory. Copilot workspace
files are also read from parent directories up to the Git root. With no Git
root, only `<workspace>` is searched. If `.mcp.json` is also a Claude Code
project file, wrap rewrites that one file once.

VS Code's Local harness is deprecated and scheduled for removal in February
2027. Copilot's native files use `mcpServers`. This command edits both,
because both are still present on developer machines.

Claude Desktop remote connectors are added in the Claude UI, not in
`claude_desktop_config.json`. This command does not change them.

## What is left unchanged

- HTTP, SSE and WebSocket entries (`url`, `httpUrl`, or a remote `type`).
  They are listed by `--list` and skipped by wrap.
- Codex `~/.codex/config.toml` and project `.codex/config.toml`.
- JetBrains IDE MCP settings.
- Windsurf / Devin `mcp_config.json`.
- Servers that are already launched through `qat proxy`.

## Backup and undo

Before the first rewrite of a file, wrap copies the original bytes to
`<file>.qat-wrap.bak` and records the pair in
`<QAT home>/wrap-manifest.json`. A second wrap does not replace that backup.

`qat wrap --undo` copies each backup back over the current file, deletes the
backup, and deletes the manifest. If you edited the file after wrap, undo
restores the pre-wrap bytes and those later edits are lost.

JSONC comments and trailing commas are accepted when reading VS Code
`mcp.json`. The rewritten file is ordinary JSON, so comments are not kept.
The backup still has the original bytes.

## Limits

- The rewritten command is an absolute path to the `qat` binary that ran
  wrap, unless `--qat-bin` is set. Moving or deleting that binary breaks the
  wrapped servers until you undo or wrap again.
- `--workspace` on a user-scoped server is the workspace wrap was run from.
  Path arguments are judged against that directory.
- Wrap does not install `qat`. The client must be able to execute the path
  written into the config.
- Built-in client tools, shell tools, and MCP servers that were not rewritten
  stay outside `qat proxy`.
