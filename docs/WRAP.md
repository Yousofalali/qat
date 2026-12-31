# `qat wrap`

`qat wrap` finds MCP servers already configured in common agent clients and
rewrites each chosen **stdio** server so the client launches `qat proxy`
instead of the original command. A plain **Streamable HTTP** entry (`url`)
is rewritten to a stdio command that runs `qat proxy-http --url <url>`, so
the client launches the same gate for a remote server. Each rewritten server
gets its own `--proof-out` path. The original file bytes are saved beside the
file, and `qat wrap --undo` takes the change out again (see
[Backup and undo](#backup-and-undo)).

This is a configuration rewrite. It is not a sandbox, and it does not see
tools the client runs itself. The shell of Claude Code or Cursor, for
example, does not pass through here.

## One command

```sh
qat wrap --list
qat wrap
qat wrap --undo
```

`qat wrap` with no flags applies the rewrite. `--list` only reports.
`--undo` takes QAT out of every file named in the wrap manifest.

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

`--auto-scope` is a strict policy: only reading, listing, searching and requests
to this computer pass, inside the workspace, and files that usually hold
passwords or keys are refused. A server that has to change something does not
work behind it; choose servers with `--server NAME`. `--deny-all` leaves the policy out, and then every `tools/call` is denied until you add
a scope grant by editing the rewritten args.

The proof file name ends with a short hash of the client, scope, and server
name, so two names that sanitize to the same text still get different paths.
A later session of the same server overwrites that proof file. Copy the proof
if you need to keep it.

### Streamable HTTP entries

A remote entry made of a `url` and, optionally, `"type": "http"` is rewritten
to:

```text
<absolute path to this qat binary> proxy-http --url <url> --auto-scope --workspace <workspace> --home <qat home> --proof-out <qat home>/wrap-proofs/<client>-<scope>-<server>-<hash>.qat-proof
```

The client now launches a local command instead of opening the URL itself.
The gate judges each `tools/call` before anything is POSTed to that URL; a
blocked call is answered with JSON-RPC `-32001` and never reaches the server.
See [HTTP_PROXY.md](HTTP_PROXY.md) for what the transport does and does not do.

Only entries that carry `url` and an optional `"type": "http"` are rewritten.
An entry with `headers`, OAuth, or any other client setting is left unchanged:
those settings are not copied into the command, so rewriting would drop
authentication or change what the client means. Wrap such a server by hand
with `qat proxy-http --url <url> --header 'Name: Value' ...` if it needs no
interactive OAuth. `httpUrl`, `serverUrl`, `sse` and WebSocket entries are
left unchanged as well.

Where an entry has a `type`, the client's stdio type replaces it: `stdio` for
Claude Code and VS Code, `local` for GitHub Copilot. Entries without a `type`
stay without one. On other clients, an entry that carries a `type` is left
unchanged for a manual wrap; an entry with a bare `url` is still wrapped.
Undo restores `url` and `type: "http"` when the client changed the file after
wrap.

## Allow an address on the internet

Write the addresses into a file, for example `grant.json`:

```json
{
  "allowed_operations": ["read", "list", "recon"],
  "allowed_domains": ["localhost", "*.workspace.qat", "docs.example.com"],
  "allowed_cidrs": ["127.0.0.1/32", "::1/128"]
}
```

`*.workspace.qat` stands for the files of the workspace. In the rewritten args
replace `--auto-scope` by `--scope-grant <path to grant.json>` and restart the
client. Changing, deleting and running stay refused whatever the file says. The
refusal of files with passwords and keys belongs to `--auto-scope` and is **not**
active with a grant.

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

- SSE and WebSocket entries (`httpUrl`, `serverUrl`, `sse`, WebSocket), and
  HTTP entries with headers, OAuth or any setting besides `url` and
  `"type": "http"`. They are listed by `--list` and skipped by wrap, with the
  reason printed.
- An HTTP entry that carries a `type` on a client other than Claude Code,
  VS Code and GitHub Copilot. Those clients' stdio type is not set here, so
  the entry is left for a manual wrap. An entry with a bare `url` is still
  wrapped.
- Codex `~/.codex/config.toml` and project `.codex/config.toml`.
- JetBrains IDE MCP settings.
- Windsurf / Devin `mcp_config.json`.
- Servers that are already launched through `qat proxy`.

## Backup and undo

Before the first rewrite of a file, wrap copies the original to
`<file>.qat-wrap.bak` and records the pair in
`<QAT home>/wrap-manifest.json`. A second wrap does not replace that backup.

`qat wrap --undo` puts the original bytes back if nothing changed the file
since wrap. If you or the client changed it (Claude Code writes to
`~/.claude.json` all the time), undo takes back only the wrapped entries and
leaves every later change in place. Then it deletes the backup and the manifest.
A file that cannot be read as JSON is left alone, with a note, and undo can be
run again.

For an HTTP entry, taking back the wrapped entry means removing `command` and
`args` and putting the `url` back (and `type: "http"` when wrap replaced a
type). A command you wrote yourself, including your own `qat proxy-http`, is
not touched.

JSONC comments and trailing commas are accepted when reading VS Code
`mcp.json`. The rewritten file is ordinary JSON, so comments are not kept.
Undo brings them back with the original bytes. If the file changed in between,
the comments cannot be put back; the backup is then kept and undo says where.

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
- A wrapped HTTP entry runs `qat proxy-http` over stdio. A client that can
  only be configured with a URL is not wrapped, and OAuth flows that the
  client used to run for a remote server are not carried over.
