# QAT Shield drop-in adapters

Copy-paste integrations that put a local kill-switch in front of agent tool calls and write a SHA-256 hash-chained receipt. Stdlib Python and Node only. No hosted service.

Canonical project URL: https://qat.steadywrk.app  
Maintainer: Yousof Al-Ali Al-Malkawi · SteadyWrk

## What these adapters do

1. Normalise the tool name and arguments (percent-decode, slash fold, NFKC, lower-case).
2. Evaluate `qat-shield.policy/1` and fail closed on malformed input.
3. Append a `qat.receipt-chain/1` receipt: sequence, `prev_hash`, decision, rule ids, and the SHA-256 digest of the arguments. Raw arguments are not stored.
4. Return the host's native allow/block signal.

This is a mediated-tool gate. A tool that never calls the adapter is not covered. Session receipts are unsigned: pin the head hash or export a signed `.qat-proof` if you need rewrite detection beyond the hash chain.

## Policy (`qat-shield.policy/1`)

| Decision | Rule ids | Examples |
|---|---|---|
| block | `block.path_escape` | `../`, `..%2f` |
| block | `block.secret_file` | `.env`, `id_rsa`, `.ssh/` (`.env.example` is exempt) |
| block | `block.destructive_rm` | `rm -rf`, `rm -fr` |
| block | `block.pipe_to_shell` | `curl … \| sh` |
| review | `review.force_push` | `git push --force` (allowed unless `QAT_BLOCK_REVIEW=1`) |
| allow | `allow.default` | unmatched calls |
| block | `fail_closed.malformed` | missing tool name or unreadable hook JSON |

Hook contract: exit `0` allows, exit `2` blocks.

## 1. MCP server / proxy

Python:

```bash
python examples/adapters/python/mcp_proxy.py --receipts .qat/mcp.receipts.json -- python your_mcp_server.py
```

TypeScript:

```bash
node --experimental-strip-types examples/adapters/typescript/mcp-proxy.ts --receipts .qat/mcp.receipts.json -- python your_mcp_server.py
```

`initialize` and `tools/list` pass through. A blocked `tools/call` returns JSON-RPC `-32001` and never reaches the child.

The repository also ships the read-only QAT MCP server (`python mcp/qat_mcp_server.py`) and `qat proxy --auto-scope -- <server>` for the signed ledger path.

## 2. Claude Code / Cursor / Cline

Shared hook:

```bash
python examples/adapters/python/pretool_hook.py
```

- Claude Code: copy `hooks/claude-code.settings.json` into the project hooks config and keep the command path valid.
- Cursor: copy `hooks/cursor-hooks.json` to `.cursor/hooks.json`.
- Cline: point the MCP server entry at the proxy (`hooks/cline-mcp.json`).

Set `QAT_RECEIPT_CHAIN` to choose the receipt file. Default: `.qat/session.receipts.json`.

## 3. LangGraph / LangChain

```python
from langchain_wrapper import wrap_tools
guarded = wrap_tools(tools)
```

`QatToolGuard.invoke` writes a receipt and raises `QatBlocked` when the policy blocks.

## 4. OpenAI Agents SDK / CrewAI

```python
from openai_crewai_guard import openai_agents_guard, crewai_before_tool

openai_agents_guard("bash", {"command": "rm -rf /"})
crewai_before_tool("read_file", {"path": "README.md"})
```

## 5. GitHub Actions

Receipt chain:

```yaml
- uses: ./examples/adapters/github-actions
  with:
    chain: examples/adapters/sample-chain.json
```

Signed `.qat-proof` (repository root action):

```yaml
- uses: Yousofalali/qat@v2.4.0
  with:
    proof: dist/session.qat-proof
```

## Verify a receipt chain

```bash
python examples/adapters/python/verify_chain.py examples/adapters/sample-chain.json
```

Browser verifier (Web Crypto SHA-256, no server): [docs/verify.html](../../docs/verify.html) — **Load Sample Receipt Chain**, then **Tamper 1 Byte**.

## Tests

```bash
python examples/adapters/tests/test_adapters.py
node examples/adapters/tests/test_receipts.mjs
```
