# QAT MCP server (stdio)

A tiny local **Model Context Protocol** server that exposes the `qat` CLI to any MCP-capable
agent harness (Claude Code, Cursor, DeepSeek Harness, …). Stdlib Python 3.9+; no dependencies,
no network, no API keys.

It runs **local read-only commands** plus the pure deterministic `qat brain decide` function.

## Tools

| Tool | What it calls | Read-only |
|---|---|---|
| `qat_doctor` | `qat doctor [--json]` | yes |
| `qat_brain_decide` | `qat brain decide --input -` (request JSON) | yes (pure function) |
| `qat_scope_check` | `qat scope check --operation … --target … --json` | yes |
| `qat_ledger_verify` | `qat ledger verify [--json]` | yes |
| `qat_proof_verify` | `qat proof verify <path> [--public-key HEX]` | yes |

Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout. Methods: `initialize`,
`notifications/initialized`, `ping`, `tools/list`, `tools/call`.
Protocol version advertised: `2025-06-18`.

## Quick start

From the repo root (after `cargo build --release -p qat-cli` — or use a release binary):

```powershell
# QAT_BIN is optional: the server looks for qat.exe next to the mcp folder, then
# target/release, target/debug, dist/qat, and PATH.
python mcp/qat_mcp_server.py
```

The Windows zip and the per-user install include this `mcp` folder. From the extracted or installed directory:

```powershell
python mcp\qat_mcp_server.py
```

`initialize` reports the workspace version from `Cargo.toml` in a source tree, or the `version` field in `manifest.json` in a packaged tree.

**Claude Code**

```powershell
claude mcp add qat -- python C:\path\to\qat\mcp\qat_mcp_server.py
# optional: --env QAT_BIN=C:\path\to\qat.exe
```

**Cursor / generic `.mcp.json`** (repo root or your client's config):

```json
{
  "mcpServers": {
    "qat": {
      "command": "python",
      "args": ["C:/path/to/qat/mcp/qat_mcp_server.py"],
      "env": { "QAT_BIN": "C:/path/to/qat/target/release/qat.exe" }
    }
  }
}
```

**DeepSeek Harness** (`~/.dsh` MCP config or the plugin MCP settings): same `command`/`args` shape.

## Try it without a client

```powershell
@'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo","version":"0"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"qat_doctor","arguments":{"json":true}}}
'@ | python mcp/qat_mcp_server.py
```

## Honesty

- The MCP server is an **integration wrapper**; the evidence claims remain the ones in
  `docs/CLAIMS.md`. It adds no new capability claims.
- `qat brain decide` is **T0 only** (deterministic; no model, no network). It returns
  `allow` / `deny` / `review` with reasons and a `decision_hash`. Exit code 3 on deny
  (the JSON is still on stdout).
- Nothing here reads credentials, browser data, or the network. The only inputs are the
  arguments you send and the local QAT ledger/scope files.
- Linux/Ring-0 remains **UNVERIFIED**; the server is cross-platform Python.
