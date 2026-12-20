# `qat proxy-http`

`qat proxy-http` puts the same `tools/call` gate as `qat proxy` in front of an
MCP server that is reached over HTTP.

The agent talks to `qat proxy-http` over stdio, with one JSON-RPC message per
line. Allowed messages are POSTed to `--url`. A blocked call is answered on
stdout with JSON-RPC error `-32001` and is not sent to the server. Each
decision is a signed ledger record. `--proof-out` writes a `.qat-proof` at
exit.

```sh
qat proxy-http --auto-scope --workspace . --home .qat \
  --proof-out session.qat-proof \
  --url http://127.0.0.1:3000/mcp
```

Without `--auto-scope` and without `--scope-grant`, every `tools/call` is
denied. `initialize`, `tools/list`, `ping` and notifications are still
forwarded.

## Transport

The upstream request follows the Streamable HTTP binding in the MCP
specification.

- Current revision 2026-07-28: one POST endpoint; the response is either one
  JSON object or a request-scoped SSE stream; `MCP-Protocol-Version`,
  `Mcp-Method` and `Mcp-Name` are sent; there is no GET stream and no session
  id.
- Revisions 2025-03-26 through 2025-11-25: the same POST endpoint, an optional
  `Mcp-Session-Id` returned by the server, an optional GET stream, and DELETE
  when the session ends. A GET that returns 405 means the server has no
  standalone stream. The GET and DELETE requests send `MCP-Protocol-Version`.
  A JSON-RPC request that arrives on the GET stream is written to the agent.
  The agent's reply, which has no `method`, is POSTed back to the server.
- On 2026-07-28, a `tools/call` also sends `Mcp-Param-{Name}` for each
  `x-mcp-header` argument found in that tool's `inputSchema`. The schema is
  taken from `tools/list`. If the agent has not listed tools yet, this
  command lists them before the call. A tool whose `x-mcp-header` annotation
  is invalid is removed from the `tools/list` result relayed to the agent.

`--protocol-version` defaults to `2025-11-25`. A request that carries
`protocolVersion` or `io.modelcontextprotocol/protocolVersion` updates the
version used on later requests.

`--header 'Name: Value'` is sent on upstream requests. Header values are not
written to the ledger.

## What this command does not do

- It does not listen as an HTTP server. A client that can only store a URL
  cannot point that URL at this command.
- It does not implement the deprecated 2024-11-05 HTTP+SSE transport.
- It does not perform OAuth.
- It does not judge server-initiated JSON-RPC requests. Those are relayed to
  the agent, and the agent's reply is forwarded. The gate judges client
  `tools/call` requests.
- Ledger records use the same append helper as `qat proxy`, so the stored
  intercept label is still the stdio gate's label. The decision is the same
  gate.
- It is not a sandbox. An allowed tool can still do whatever that server does.
