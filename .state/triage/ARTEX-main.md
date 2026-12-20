# ARTEX-main — Strike triage

**Paths below:** relative to `raw/ARTEX-main/ARTEX-main/`.

**Verdict:** the best reference for **receipts-first** autonomous testing: dual asset/exploration graphs, lease-based planner/worker execution, rule + argv approval gate, dial-time target pins, and proof verification against bound traffic. AGPL-3.0: use as an isolated service or clean-room the contracts for `qat-strike`.

- **Purpose:** self-hosted LLM-driven pentest platform; planner emits intents, workers run real tools, and findings remain bound to evidence/traffic through two linked graphs and explicit budgets/approval gates (`README.md:28-43,144-230`).
- **Languages/build:** Go 1.26.11 backend (`go.mod:1-4`), PostgreSQL, Next.js UI embedded in the binary, Docker workers/sandboxes, `norma` agent SDK and go-mitmproxy (`README.md:1152-1213`).
- **License:** GNU AGPL-3.0 only, plus maintainer usage restrictions/disclaimer (`README.md:1257-1294`).

## Top 8 reusable components / models / protocols

1. **Dual-graph data model** — `db/schema.sql:41` (assets), `:174-198` (`exploration_nodes` kinds/states), `:259-292` (`spawns|derived_from|yields|proves|covers` edges + anchors), `:309-326` (`activity` tool/token trace). `docs/ARCHITECTURE.md:8-23` explains the clean separation: asset graph = *what exists*; exploration graph = *what was tried, what resulted and why*; findings anchor back to assets. This is the strongest model for QAT's `recon`/`plan`/`evidence` split.
2. **Goal decomposition + closed-loop planner/worker engine** — `agent/goals.go:72-129` turns a goal into goal specs/constraints; `agent/planner.go:702` is one planning round; `agent/worker.go:695` executes an intent; `server/engine.go:1052,1180,1499` starts the planner loop and N workers; `db/exploration.go:1391-1454` implements claim token, heartbeat and settle. QAT should adopt this as a durable `Goal → Intent → Worker` loop with leases/fencing, not an in-memory agent loop.
3. **Intercept rule/approval protocol** — `db/schema.sql:1141-1206` defines `intercept_rules` (`string|regex|argv`, `allow|deny|ask`, priority/timeout) and `intercept_pending`; `intercept/intercept.go:381-412,448-459` holds the rule cache, decision actor/source and default-gated tools; `guard/guard.go:103-142` runs pre-tool hooks; `intercept/argv.go:78-90,174-200` parses a simple command and exact argv prefix. QAT's `ApprovalBroker` should mirror the immutable rule/decision/actor fields and never let a wrapper or retry bypass them.
4. **Target gate + dial-time pins + sandbox egress** — `intercept/target_gate.go:140,279,506` checks targets, pins and fresh DNS resolution; `db/schema.sql:1213-1237` stores host/port pins with resolved IPs/version/approver; `sandbox/policy.go:140-172,220-231` composes allow/deny domain+CIDR+never-list policy for the sandbox; architecture note at `docs/ARCHITECTURE.md:101-109`. This is the right pattern for QAT's `ScopeGate`: re-check at connection time, pin what was approved, and make deny rules win.
5. **Evidence-bound finding verification** — `server/finding_verification.go:140-213` requires proof traffic bindings, a declared POE level, minimum-length quotes and an exact quote match in the decoded bound response; `db/finding_traffic.go:524-598` re-checks the bound traffic IDs, host/asset linkage and fails closed; `db/exploration.go:2164-2192` enforces quote/whole-line matching for tool evidence. QAT should copy this "finding is only as strong as its bound receipt" rule, while labelling agent-declared POE separately from server-observed proof.
6. **Traffic evidence snapshots and replay** — `traffic/evidence.go:23-90` defines the minimal exchange evidence read; `db/finding_traffic.go:77-135` normalizes/hashes snapshots; `traffic/replay.go` is the replay path; `db/exploration.go:2195-2208` re-checks evidence quotes against authoritative tool results. Reuse the `TrafficSnapshot {req_head, resp_head, req_hash, resp_hash, status, hashes}` shape and immutable evidence store; QAT adds keyed hashing/encryption and retention policy.
7. **Coverage ledger + gaps** — `db/coverage_ledger.go:56-118` models `surface + risk_area + vector + outcome + evidence + reason`, and `:336` builds gaps/unexamined mandatory classes with completeness caveats. This is a concrete way to prevent "not found" from being read as "clean". QAT's planner should consume `CoverageGap` rather than rely on an LLM's own estimate of completeness.
8. **Run controls: budgets, failover, untrusted boundary** — `agent/budget.go:50-112` defines task/intent token, turn and cost budgets and wrap-up margins; `llmpool/pool.go:48-149` and `llmpool/health.go:25-139` provide provider failover/health/circuit breaking; `README.md:326-341` describes budget, noise governor and the untrusted-output boundary (`agent/untrusted_boundary.go:11`). QAT should implement these as hard invariants in its Rust runner, not prompt-only guidance.

**Also reusable:** `db/schema.sql:294-307` task constraints, `agent/tools.go:344-346` worker-trace sharing, and the `llmpolicy` quota/compat package. Keep these in the same run-control layer.

## Honest caveats / gaps

- AGPL-3.0 plus additional usage terms: do not copy code into a non-AGPL QAT binary. Prefer clean-room reimplementation of the data/gate contracts or a separately deployed sidecar with source-offer compliance.
- `README.md:309-313` says the target gate is **on only for a task with a linked company/asset rules**; egress enforcement depends on sandbox mode (default `ARTEX_SANDBOX=required`, `README.md:1307`, but `off` exists). QAT must make scope/egress mandatory rather than optional.
- The verification routine proves that quoted evidence appears in bound traffic; it is not a universal proof of exploit impact. Keep status/proof-class vocabulary explicit and never promote unbound evidence.
- Large monorepo tied to `norma`, PostgreSQL, Docker workers and the UI; do not embed wholesale.
- No standalone C2/implant framework found; operator interaction/approval is the only suitable control-plane analogue.

## Integration into qat-strike (scope-gated)

- Make this the primary design reference for `qat-strike::gate` and `qat-strike::evidence`: signed engagement grant → target gate at declaration **and** resolved address → RoE/rule/approval → sandbox egress → tool call. Persist each decision with actor/source and exact args hash.
- Port the goal/intent/lease model into QAT's planner: goals, intents, claim tokens, heartbeats, deterministic settle, bounded concurrency and token/turn/cost budgets. Workers receive only their intent's scope and anchored assets; every tool call passes the gate.
- Require findings to reference an immutable traffic/command snapshot; verification recomputes quote hashes and asset links from the store. Store `verified`, `unverified`, `blocked` and the verifier version separately from model claims.
- Adopt the coverage ledger/gap model so QAT reports qualification caveats; a missing finding or unfinished class is explicit state, not a silent success.
- If used as a sidecar, isolate the AGPL service and put QAT's envoy/gate and evidence sink in front; never expose its operator UI/API without QAT auth. Prefer clean-room for the small gate/evidence APIs.
