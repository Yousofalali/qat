# pentagi-main — Strike triage

**Paths below:** relative to `raw/pentagi-main/pentagi-main/`.

**Verdict:** the strongest reference for a durable agent runtime: role-separated workers, typed tool registry, persisted tool-call ledger, graph-event API, and context compaction. Reuse the models/contracts in Rust; do not copy the whole Go platform.

- **Purpose:** self-hosted multi-agent pentest platform; agents plan and execute real tools in isolated Docker workspaces, with PostgreSQL/pgvector memory and optional Neo4j/Graphiti (`README.md:58-89`).
- **Languages/build:** Go 1.26.5 backend (`backend/go.mod:1-3`), React/TypeScript frontend, Docker Compose and PostgreSQL/pgvector; optional Graphiti/Neo4j, Langfuse/OTel.
- **License:** MIT (`LICENSE:1-3`). No copyleft obstacle to clean-room adaptation; retain copyright/third-party notices.

## Top 8 reusable components / models / protocols

1. **Typed tool taxonomy + JSON-schema registry** — `backend/pkg/tools/registry.go:56-141` defines tool classes (environment, network search, vector DB, agent, result-store, barrier) and the name→type map; `:174-460` holds the concrete `llms.FunctionDefinition` schemas. Barrier tools (`done`, `ask`; constants at `:11-13`) are useful control checkpoints. Port the class/`ToolSpec` model and schema generation; it cleanly separates ordinary tools from human gates.
2. **Tool executor + immutable call/result ledger** — `backend/pkg/tools/executor.go:141-158` carries flow/task/subtask + DB/log providers; `:283-414` creates `Toolcall` rows, persists messages/results, records duration and failure state, and optionally summarizes output. The stored result can be an LLM summary (`:353-372`), so QAT must keep raw bytes and its SHA-256 separately from any summary.
3. **Flow → Task → Subtask worker contracts** — `backend/pkg/controller/flow.go:40-60`, `backend/pkg/controller/task.go:23-41`, `backend/pkg/controller/subtask.go:21-38` expose explicit lifecycle interfaces (`Run`, `Stop`, `Finish`, `Report`, `Settle`, `Invalidate`). This is a proven shape for a QAT engagement → task → intent hierarchy and lets a scheduler cancel or invalidate work cleanly.
4. **Normalized execution/evidence tables** — `backend/pkg/database/models.go:939-1113` defines `Flow`, `Task`, `Subtask`, `Msgchain`, `Msglog`, `Toolcall`, `Termlog`, plus `MsgchainType` roles at `:194-212`. The useful design is the normalized chain (`chain` JSONB) → message → tool-call → terminal log with parent IDs, status, status-duration and token/cost fields.
5. **Chain AST + bounded summarizer** — `backend/pkg/cast/chain_ast.go:40-84` models sections/body pairs/tool-call pairs; `backend/pkg/csum/chain_summary.go:19-41,44-68` defines byte/section budgets and a preserving QA summarizer. Reuse as a `CompactionPolicy` so long campaigns compact old turns without breaking tool-result pairing or provenance links.
6. **Docker workspace + terminal/file tool contract** — `backend/pkg/docker/client.go:96-112` is the container boundary (run/stop/exec/stat/copy/cleanup); `backend/pkg/tools/terminal.go:122-190` dispatches shell, read, write and diff-edit. The per-flow container model is a good `SandboxSpec` reference, but it is isolation, not authorization; QAT must add scope/RoE gates in front of it.
7. **GraphQL control + subscription schema** — `backend/pkg/graph/schema.graphqls:281-313` exposes Flow/Task/Subtask; `:1075-1144` provides create/stop/finish/delete flows plus task/log/screenshot subscriptions. Good model for the operator UI/event API and idempotent control commands; expose only through QAT's authenticated `OperatorChannel`.
8. **Long-term vector memory + Graphiti client** — `backend/pkg/tools/memory.go:22-50` scopes pgvector memory by flow/task/subtask and `doc_type` (default threshold 0.2, limit 3); `backend/pkg/graphiti/client.go:12-38,42-84,121-180` wraps temporal/entity/context/successful-tool searches. Treat both as retrieval hints, never as proof; attach source IDs and hashes to every recalled item.

## Honest caveats / gaps

- This layer has no single fail-closed, code-level engagement scope/RoE gate comparable to ARTEX or Pentest Swarm. Agent prompts and container isolation are not authorization; QAT must own `EngagementGrant → ScopeGate → RoE → Approval → Sandbox`.
- `README.md:901` warns flow sandboxes publish OOB callback ports from a 2000-port window on `DOCKER_PUBLIC_IP` (`0.0.0.0` by default), and Docker can bypass host firewall rules. Do not copy this default into QAT; bind a dedicated, firewall-controlled engagement network.
- The executor writes an LLM summary as the tool result for large terminal/browser output (`backend/pkg/tools/executor.go:353-372`). Preserve raw artifacts for evidence and verification before this step.
- MIT permits reuse, but the repo is a full product with a large frontend, many tests and provider plugins. Port interfaces/selected algorithms; don't embed the stack blindly.

## Integration into qat-strike (scope-gated)

- Build QAT's `plan` layer on the Flow/Task/Subtask state contracts: `Engagement → Task → Intent`, with explicit lease, cancellation, `Report` and settle events; persist the ledger before any tool call runs.
- Port the tool taxonomy to a Rust `ToolClass` + `ToolSpec` (schema, read-only, barrier, approval-needed, timeout, idempotency). QAT's `ToolExecutor` should persist the raw result hash/time and separate the model-facing summary.
- Add QAT's mandatory gate: a signed engagement grant (scope CIDRs/domains/ports, exclusions, time window, caps) must admit every target/tool call; default deny when scope is empty or stale. Only then create/execute the per-engagement container.
- Adopt the chain AST/compaction algorithm for long-lived planner/worker transcripts; keep the original raw messages/evidence addressable by ID.
- If PentAGI is run at all, use it as an optional MIT sidecar on a restricted engagement network that accepts QAT jobs only; whitelist its tools by name and never let its autonomous planner bypass QAT policy. Default to clean-room Rust rather than embedding.
