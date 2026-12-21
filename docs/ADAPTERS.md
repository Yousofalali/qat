# QAT Shield adapters

QAT Shield is the local kill-switch and SHA-256 receipt layer for agent tool calls. The drop-in examples live in [`examples/adapters/`](../examples/adapters/README.md).

**Definition.** A QAT Shield adapter intercepts a mediated tool call, applies `qat-shield.policy/1`, writes a `qat.receipt-chain/1` receipt, and returns the host's native allow or block signal. Arguments are stored as SHA-256 digests only.

**Not a sandbox.** If the agent can run a tool that never enters the adapter, QAT does not see that call.

## Adoption map

| Host | Example | Native signal |
|---|---|---|
| MCP stdio server | `examples/adapters/python/mcp_proxy.py` and `examples/adapters/typescript/mcp-proxy.ts` | JSON-RPC `-32001` on block |
| Claude Code | `examples/adapters/hooks/claude-code.settings.json` | PreToolUse exit 0 / 2 |
| Cursor | `examples/adapters/hooks/cursor-hooks.json` | hook command exit 0 / 2 |
| Cline | `examples/adapters/hooks/cline-mcp.json` | MCP proxy in front of the child server |
| LangGraph / LangChain | `examples/adapters/python/langchain_wrapper.py` | `QatBlocked` |
| OpenAI Agents SDK | `examples/adapters/python/openai_crewai_guard.py` | `allowed: false` |
| CrewAI | same module, `crewai_before_tool` | `False` stops the tool |
| GitHub Actions | `examples/adapters/github-actions/action.yml` | job fails on `TAMPER DETECTED` |

## Receipt verification

Anyone can recompute the chain:

- CLI: `python examples/adapters/python/verify_chain.py <file>`
- Browser: [verify.html](verify.html) uses `crypto.subtle.digest('SHA-256', …)` with no server
- CI: the composite action in `examples/adapters/github-actions/`

A one-byte edit of `args_sha256` must flip the browser verifier from `PASS` to `TAMPER DETECTED`.

## Signed proofs

The SHA-256 receipt chain is tamper-evident and unsigned. The signed Sijill `.qat-proof` path (`qat proof verify`) remains the offline Ed25519 + BLAKE3 evidence bundle. Use both when a third party must check the record without trusting the operator's disk.

Maintainer: Yousof Al-Ali Al-Malkawi · [SteadyWrk](https://steadywrk.app) · [qat.steadywrk.app](https://qat.steadywrk.app)
