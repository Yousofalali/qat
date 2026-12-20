# ARTEX-CC-main — Strike triage

**Paths below:** relative to `raw/ARTEX-CC-main/ARTEX-CC-main/`.

**Verdict:** the cleanest reference for QAT's **tool-hand protocol**: 72 MCP tools, durable engagement graph, multi-client intent claims, SHA-256 evidence, recording proxy/egress policy, and append-only audit. It deliberately has no planner; QAT supplies the brain and the authorization gate. AGPL-3.0 boundary applies.

- **Purpose:** "Use your Claude subscription to run pentests" — Claude Code calls 72 ARTEX MCP tools; the server owns assets, exploration graph, findings, coverage, PostgreSQL, recording proxy, evidence and reports (`README.md:22-24,40-65`). No separate LLM API key and no agent loop.
- **Languages/build:** Go 1.26.11 (`go.mod:1-10`), PostgreSQL (`store/schema.sql`), React/Vite web UI, `mcp-go` server, `go-mitmproxy` traffic proxy (`AGENTS.md` project structure).
- **License:** GNU AGPL-3.0-only; derived from ARTEX (`README.md:147-155`). Prior v0.1.0–v0.3.0 releases had an MIT file in error and remain AGPL (`README.md:153-155`).

## Top 8 reusable components / models / protocols

1. **MCP server + registry + dual transport** — `tools/tool.go:42-80` defines `Tool {name, description, category, schema, read_only, run}` and an ordered registry; `mcpserver/server.go:133-200` wires tools/hooks/resources; `mcpserver/handler.go:14-78` bridges MCP requests to typed results; `mcpserver/transport_http.go:16-35` and `mcpserver/transport_stdio.go:13-22` expose Streamable HTTP and stdio; `mcpserver/switch.go:11-66` re-registers every tool on engagement switch. This is the best concrete template for QAT's `McpToolSpec` and tool catalogue.
2. **Store contract + PostgreSQL engagement schema** — `tools/deps.go:15-146` lists all operations (assets, exploration, findings, credentials, coverage, engagements, evidence, claims, target changes, import/export); `store/schema.sql:13-26` companies/assets, `:115-190` explorations/nodes/edges/activity, `:211-229` tasks/scope, `:280-341` findings/coverage ledger. Use it as QAT's storage contract and migration baseline.
3. **Intent claims, leases and holder identity** — `tools/claim.go:19-159` defines lease duration, session/identity/owner precedence, HMAC-redacted holder labels, and claim conflict errors; `tools/intent_tools.go:20,190,256,318` owns `start_intent`/`complete_intent`/`cancel_intent`/`release_intent`; `tools/lease_tools.go:13-39` exposes leases. This is a robust multi-agent coordination model (MCP session + verified `X-Artex-Identity` + optional owner label).
4. **Scope model with breadth checks** — `store/scope.go:23-124` defines task scope, public-suffix and CIDR breadth rejection (public IPv4 narrower than /16; IPv6 narrower than /32; local ranges excepted); `:454-570` implements `IsInScope`/`LoadScope`; `tools/scope_tools.go:15-45` exposes `check_scope`; `tools/evidence_tools.go:390-408` checks commands against scope. QAT should take the "no public suffix / no huge public CIDR" rule into its `EngagementGrant`.
5. **Evidence artifacts + fact verification** — `evidence/evidence.go:31-41,76-133` stores evidence files at 0600/0700 with generated IDs, sizes and SHA-256; `tools/evidence_tools.go:344-462` runs bounded `capture_command_output` (scope/gate check, timeout, output cap, privilege drop, captured before/after); `tools/fact_evidence.go:145-224` matches quoted evidence against captured input; `tools/fact_verify.go:20-90` accepts only bound/verified facts or operator hints. Port this provenance model directly into QAT's `Evidence`/`Finding`.
6. **Recording proxy + egress policy + replay** — `traffic/traffic.go:262,376` are the traffic store/proxy; `traffic/scope.go:148-266` applies scope + allow-list egress with alert/block/observe outcomes and `scope.out` audit events; `traffic/evidence.go:19-46` reads bound exchanges; `tools/traffic_tools.go:290-414` exposes `traffic_replay`. QAT should use this pattern for a mandatory recording/egress proxy and keep replay host-pinned.
7. **Identity + append-only audit chain** — `identity/identity.go:68-143,210-234` issues/verifies HMAC-signed identity tokens (key ID, TTL); `mcpserver/identity.go:46-85` installs them in the HTTP stack; `audit/event.go:20-101` defines `target|agent|anthropic` streams and a versioned record; `mcpserver/toolcall_audit.go:44-98` records tool name, read-only flag, arg HMAC, identity trust, session hash, task/exploration IDs. Excellent `AuditEvent`/`Operator` model for QAT's chain-of-custody.
8. **Coverage + report/export integrity** — `tools/scope_tools.go:112-160` blocks `no_issue_found`/`ruled_out` claims for discovery areas unless a real wordlist/discovery checklist exists; `report/report.go:44` renders Markdown reports; `store/export.go:16,569` provides full engagement export/import. This prevents "empty scan = clean target" and gives a concrete coverage ledger; QAT should adopt its `coverage` and "not applicable/needs follow-up" vocabulary.

## Honest caveats / gaps

- **No planner/agent loop** by design; QAT must supply campaign planning, scope grants, approvals, verification policy and operator control. `check_scope` is advisory unless the QAT gate enforces it on every call.
- AGPL-3.0-only + ARTEX-derived code: do not paste into a closed/permissive QAT binary without a licensing decision; a separately deployed sidecar must satisfy AGPL source/notice obligations.
- 72 tools include active traffic/credential/process operations. Do not expose the whole catalogue by default; disable `traffic_*`, replay, capture, credential and any destructive tools until QAT policy enables them.
- `switch_engagement` re-registers tools under the same server process; require QAT operator/session authorization and scope check before switching.
- Evidence is stored and hash-addressed, but "verified" fact status still depends on a quote-matching or operator-hint rule; it is not a universal proof of impact. Label proof class explicitly.

## Integration into qat-strike (scope-gated)

- Reuse this as the reference for QAT's `McpToolSpec`/registry and optional external MCP adapter. Start with read-only engagement/graph/evidence tools; put `start_intent`-style mutations behind QAT's `ApprovalBroker`.
- Use the store contract/schema subset for QAT's engagement DB: assets, exploration nodes/edges, findings, evidence, traffic bindings and coverage. Import/export keeps provenance and IDs intact.
- Implement claims as QAT leases with explicit holder identity, heartbeat, takeover and HMAC labels. For multi-agent execution, every claimed intent carries the engagement grant/scope snapshot; no cross-engagement switching without a new admission.
- Run a QAT-owned recording proxy/egress check for any traffic path, and make replay/HTTP tools host-pinned. Bind recordings and command outputs to evidence IDs before tool output reaches the model.
- Emit QAT audit events with the fields in `mcpserver/toolcall_audit.go:44-98` plus `sha256`, UTC, raw-vs-inference separation and verifier version; mirror the 3-stream (`target`, `agent`, `anthropic`) split if LLM prompts are recorded.
- If running ARTEX-CC as a sidecar, run it in its own container on a QAT-managed network, use per-engagement MCP tokens, filter the tool list, and do not expose its web UI or MCP endpoint outside the engagement network.
