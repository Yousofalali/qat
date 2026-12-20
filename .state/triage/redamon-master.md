# redamon-master — Strike triage

**Paths below:** relative to `raw/redamon-master/redamon-master/`.

**Verdict:** richest reference for a full engagement state machine: phase-gated tools, human confirmation, RoE/guardrail layering, multi-tenant attack-surface graph, parallel Fireteams, and EvoGraph attack memory. Take the models and gates; do not lift the multi-tenant product stack or treat prompt-level controls as enforcement.

- **Purpose:** self-hosted, multi-tenant AI pentest platform: recon pipeline → Neo4j attack-surface graph → LangGraph pentest agent with human approval gates → EvoGraph memory → reports/remediation (`README.md:9,32-44`; `docs/readmes/ARCHITECTURE.md:96-153`).
- **Languages/build:** Python 3.11/3.12 services, Next.js 16 / React 19 / TypeScript / Prisma, Neo4j, PostgreSQL, Docker Compose (`AGENTS.md:86-95`).
- **License:** MIT (`LICENSE:1-3`); third-party inventory at `THIRD-PARTY-LICENSES.md`.

## Top 8 reusable components / models / protocols

1. **`AgentState` + LangGraph ReAct/phase state machine** — `agentic/state.py:1010-1073` is a typed state contract for phases, objective history, approvals, tool confirmations, traces, budgets and pending decisions; `agentic/orchestrator.py:89-147,482-499` constructs the node graph (initialize → think → execute → approval/confirmation → response). Port the explicit phase/awaiting-approval/awaiting-confirmation model into QAT's `CampaignState`.
2. **Tool registry + phase-aware executor** — `agentic/prompts/tool_registry.py:80-140` is the single source of tool metadata/purpose/format; `agentic/tools.py:2443-2459,2868-2900,3422-3430` enforces phase access before dispatch, and `agentic/project_settings.py:73-98` marks dangerous tools and `job_spawn` inner calls. This is a clean `ToolSpec { phases, read_only, dangerous, schema, handler }` reference.
3. **RoE + hard guardrail + human confirmation gate** — `agentic/orchestrator_helpers/roe_gate.py:101-207` checks forbidden tools/categories, forbidden phase, recon budget, and unconfirmed dangerous calls; `agentic/project_settings.py:73-98,104-106` defines dangerous tools and mutex groups; `agentic/orchestrator_helpers/hard_guardrail.py:338-392` is the deterministic government/military/education/IGO domain floor; `agentic/orchestrator_helpers/nodes/tool_confirmation_nodes.py:17-57` pauses/resumes a call. QAT should keep the same fail-closed, pre-dispatch shape and add enforced time/rate limits.
4. **Recon orchestrator + isolated scan containers** — `recon_orchestrator/api.py:1506-1591` owns start/status/stop/pause/resume for recon; `recon_orchestrator/models.py:80-115` is the job/state/log/SSE contract; `recon_orchestrator/container_manager.py:583-643` and `recon_orchestrator/resource_governor.py:545-577` manage per-run containers, memory envelopes and log streams. Useful `ReconJob` lifecycle; QAT must place its own signed job credential/scope grant in front.
5. **Attack-surface graph schema/catalog** — `graph_db/schema_keys.py:22-99` declares identity keys (tenant-scoped `user_id`/`project_id`); `:412-450` covers EvoGraph labels; `graph_db/schema.py:749` initializes constraints/indexes; `docs/readmes/GRAPH.SCHEMA.md:36-44,80-87` documents the single-source catalog (45 constraints, 77 indexes). This is the best schema to derive QAT's asset/exploration model from (kind, parent scope, tenant, first/last seen, confidence, relation).
6. **Tenant-scoped Cypher safety layer** — `graph_db/tenant_filter.py:1210-1263` injects mandatory tenant predicates into node patterns; `:1469-1539` refuses queries that cannot be proven scoped, names `Muted`, uses procedures/off-graph clauses or Unicode escapes; `agentic/tools.py:795-802,1030-1031` calls it before execution. QAT should not execute free-form LLM Cypher without this (or a stricter typed-query builder).
7. **Fireteam + wave parallelism** — `agentic/state.py:547-634,1186-1198` defines `ToolPlan`, `FireteamPlan`, member specs/results and escalation state; `agentic/orchestrator_helpers/nodes/fireteam_deploy_node.py:493` fans out; `agentic/orchestrator_helpers/fireteam_member_graph.py:78-102` compiles each member's own ReAct graph; `agentic/project_settings.py:104-106` supplies sandbox mutex groups. Reuse as QAT's `Wave`/`Subteam` with max-concurrency caps, explicit per-member approvals and a single parent approval channel.
8. **EvoGraph attack-chain memory** — `graph_db/schema_keys.py:412-450` declares `AttackChain`, `ChainStep`, `ChainFinding`, `ChainDecision`, `ChainFailure`; `agentic/orchestrator_helpers/chain_graph_writer.py:443,553,920,1006` writes them; `docs/readmes/README.AGENTIC_SYSTEM.md:3886-3984` is the clearest model: chain → ordered steps, findings, failures, decisions and bridges to the recon graph. Adopt for QAT's `redteam` ledger, keeping model-inferred fields distinct from verified facts.

**Also reusable:** per-person MCP tool fleet with fail-closed bearer auth — `mcp/servers/nmap_server.py:27-79`, `mcp/servers/metasploit_server.py:1610-1712`, `mcp/servers/_auth_middleware.py:1-20`; and the scoped `Metasploit` console/session tool surface. If used, these remain inside a QAT-isolated sandbox, not on a published interface.

## Honest caveats / gaps

- Very large product monorepo; moving it wholesale would duplicate QAT's orchestrator, UI and tenancy. Reuse the MIT-clean schema/state/gate designs and adapt selectively.
- **Stealth Mode is prompt-level only** (`docs/readmes/README.AGENTIC_SYSTEM.md:684-686`), and RoE rate limits/time windows are also documented in the prompt (`docs/readmes/README.AGENTIC_SYSTEM.md:3316-3330`); the code gate in `agentic/orchestrator_helpers/roe_gate.py` enforces forbidden tools/categories, phase and recon budget. QAT must enforce rate/blackout/window limits in its own executor.
- The hard guardrail is a safety floor (government/military/education/IGO domains), not an authorization grant; true scope must come from a signed engagement grant.
- EvoGraph content includes LLM judgments; it is structured memory, not proof. Mark `ChainFinding`/`ChainDecision` provenance and require QAT evidence binding before promotion.
- MCP servers bind container interfaces; isolation relies on network setup and fail-closed tokens. Keep them off host-published ports.

## Integration into qat-strike (scope-gated)

- Build the `plan` state machine around `CampaignPhase`, `Objective`, `PendingApproval`, `PendingToolConfirmation`, `Budget` and `Trace`; require an explicit operator-approved transition between informational → exploitation → post-exploitation. Copy the confirmation flow but route it through QAT's single `ApprovalBroker`.
- Represent every tool with `phases`, `read_only`, `dangerous`, `mutex_group`, JSON schema and handler. Before dispatch run: engagement grant → scope → RoE tool/category/phase → approval → sandbox; look through `job_spawn`/wrapper calls to the real inner tool.
- Implement read-only graph access via parameterized queries or the tenant-filter/refusal design, with a query timeout and result hashing. A hostile prompt must not reach raw Cypher or graph-write procedures.
- Adapt `Fireteam` and plan waves as bounded parallel QAT subteams (cap members, cap concurrency, explicit shared blackboard/context and one escalation path). Preserve the parent's scope/guardrail state in every member.
- Record EvoGraph-style chains in QAT's ledger with `observed|inferred`, `sha256`, UTC and evidence IDs. Label raw tool output and LLM analysis separately.
