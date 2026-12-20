# GROUP_STRIKE — Strike-domain synthesis (Wave 1)

**Decision:** build `qat-strike` as a small Rust **control plane**, not a merge of seven products. Take the durable models, gate protocols and evidence rules below; keep every implementation replaceable behind a QAT-owned adapter.

**Licenses:** MIT — `pentagi-main`, `hexstrike-ai-master`, `redamon-master`. AGPL-3.0-only — `Pentest-Swarm-AI-main`, `ARTEX-main`, `ARTEX-CC-main`, `Dark-Moon` (pre-v1.7.0 GPL-3.0). Keep AGPL programs outside the crate as separately deployed services (source/notice review required) or clean-room their contracts. MIT still needs dependency/notice review.

## Source → QAT map

| Concern | Strongest source patterns | QAT surface |
|---|---|---|
| Authorization, scope, RoE | ARTEX target gate/pins/egress; Pentest Swarm fail-closed scope + RoE kill switch; RedAmon hard guardrail + RoE gate | `gate` — signed `EngagementGrant`, `ScopeRule`, `RoE`, default deny |
| Recon / attack surface | RedAmon recon orchestrator + graph catalog; ARTEX asset graph; ARTEX-CC MCP/ingest tools; Pentest Swarm coordinator; Hexstrike profiling; PentAGI search/memory | `recon` — `ReconJob`, `ReconScheduler`, `ToolAdapter`, `AssetGraph` |
| Planning / work control | ARTEX Goal→Intent leases + coverage; PentAGI Flow→Task→Subtask + compaction; RedAmon `AgentState`/phases/Fireteam; Pentest Swarm blackboard; ARTEX-CC intents; Dark-Moon playbooks | `plan` — `Campaign`, `Goal`, `Intent`, `Lease`, `BudgetLedger`, `CoverageLedger`, `Planner`, `Subteam` |
| Tool execution | ARTEX guard/intercept/argv/sandbox; ARTEX-CC registry/transport/claims; PentAGI typed registry/executor; RedAmon phase gate/confirmation; Pentest Swarm coordinator; Hexstrike MCP/REST; Dark-Moon allow-list/privacy gateway | `exec` — `ToolSpec`, `ToolRegistry`, `ToolCall`, `ToolResult`, `ToolExecutor`, `SandboxSpec`, `ArgvRule` |
| C2 / operator control | No beacon/implant framework. Closest: RedAmon operator-approved Metasploit console/reverse-shell handlers + WebSocket approvals; ARTEX intercept/`ask_operator`; ARTEX-CC sessions/claims/audit; PentAGI GraphQL subscriptions; Dark-Moon prompt socket/dashboard | `ctl` — `OperatorChannel`, `ApprovalBroker`, `SessionBroker`, `RunControl`, append-only `EventStream` |
| Evidence / redteam | ARTEX bound-traffic verification; Pentest Swarm oracles + Ed25519 provenance + attack graph/FixPlan; RedAmon EvoGraph; ARTEX-CC SHA-256 evidence; Dark-Moon proof classes/weak-link paths | `evidence` + `redteam` — `EvidenceStore`, `TrafficSnapshot`, `Finding`, `Verification`, `AttackPath`, `Retest`, `Report` |

## Candidate Rust surface (names, not implementation)

- `qat_strike::model`: `EngagementGrant {scope, exclusions, windows, caps, signature}`, `AssetNode`, `Intent/Lease`, `Evidence {sha256, utc, args_hash, raw_ref, verifier_version}`, `TrafficSnapshot`, `Finding {proof_class, status, evidence_ids}`, `Verification`, `AttackPath {provenance, weak_link_level, hypothesis}`, `StrikeEvent`. Keep raw facts and inference references separate.
- `qat_strike::gate::Gate::admit(&EngagementGrant, &ToolRequest, &Usage) -> Admission`; `Gate::kill()`; typed denial + decision ID. Re-check at resolved IP, redirect and dial; deny on empty/stale scope.
- `qat_strike::recon::{ReconScheduler::submit(ReconJob, &Grant) -> JobId, AssetGraph::upsert(Observation) -> AssetId, ReconScheduler::cancel(JobId)}`.
- `qat_strike::plan::{Planner::propose(&Situation) -> Vec<IntentProposal>, LeaseStore::claim(IntentId, Holder, Ttl) -> Lease, CoverageLedger::gaps()}`.
- `qat_strike::exec::{ToolRegistry::register(ToolSpec), ToolExecutor::invoke(GatedCall) -> ToolResult, SandboxSpec::for_engagement(&Grant)}`.
- `qat_strike::evidence::{EvidenceStore::put(bytes, Source) -> EvidenceId, FindingVerifier::assess(Finding, EvidenceView) -> Verification, AttackPathBuilder::from_findings(...) -> AttackPath}`.
- `qat_strike::ctl::{ApprovalBroker::request(ApprovalRequest) -> ApprovalId, SessionBroker::open(ApprovedSessionSpec) -> SessionHandle, EventStream::subscribe(...)}`.
- `qat_strike::modelio::{TokenVault, Redactor, Presenter}` for placeholder-sensitive model I/O; `qat_strike::event::EventBus::publish(StrikeEvent)` on JetStream subjects such as `qat.strike.evidence.recorded` and `qat.strike.finding.verified`, carrying hashes/UTC for qat-re, qat-forge and qat-ring0.

## Admission pipeline and C2 boundary

**Every path:** signed `EngagementGrant` → scope admission (declared target + resolved address; re-check redirects/dials) → RoE/caps/blackout/kill-switch → tool/phase/category allow-list → approval for dangerous/active operations → per-engagement sandbox with pinned egress → raw capture (`sha256` + UTC) → parser/LLM inference explicitly marked → verifier/proof class → finding/attack path → event. No prompt-only gate is enough; wrappers (`job_spawn`, deferred/MCP dispatch, retries, re-registration) must not bypass the inner tool's check.

**C2 is a command/approval plane, not an implant framework.** Implement authenticated operators, expiring session leases, timeouts, hard stop and full audit; no implicit listener. No source repo provides a general beacon/implant system. The only C2-adjacent code is RedAmon's operator-managed Metasploit/reverse-shell surface, with per-person sandboxes and opt-in host port pools (`docs/readmes/ARCHITECTURE.md:264-279`); live sessions, if ever added, stay behind the same grant, approval and audit.

## Build order and cuts

1. **First:** `gate`/`event`/`evidence` with tests for expired/empty grants, excluded CIDR, resolved-IP mismatch, redirect, DNS pin change, blackout, caps, kill switch, wrapper bypass, tampered evidence and failed quote checks. No adapter ships before these pass.
2. Add the MCP tool registry and one read-only recon adapter, then durable intents/leases, budgets, coverage, plan waves and Fireteam-style subteams. Use ARTEX-CC's 72-tool contract as catalogue reference, not entitlement.
3. Add proof verification, proof classes, attack-path weak-link ranking and reports. Only then enable active exploitation or live sessions.
4. Optional sidecars only: AGPL services isolated behind a QAT-owned gate/proxy; MIT platforms are too heavy to embed. Never expose Hexstrike `/api/command`, Dark-Moon's full allow-list as-is, or an unfiltered MCP catalogue.

**Reject:** prompt-only scope/“stealth mode”, raw shell endpoints, agent self-reported “verified”, unbounded commands/retries, cross-engagement `switch_engagement` without new admission, AGPL code in a non-AGPL binary.

**Anchor refs:** scope/RoE `raw/ARTEX-main/ARTEX-main/intercept/target_gate.go:140` and `raw/Pentest-Swarm-AI-main/Pentest-Swarm-AI-main/internal/roe/gate.go:80`; planning `raw/ARTEX-main/ARTEX-main/agent/planner.go:702` and `raw/redamon-master/redamon-master/agentic/state.py:1010`; evidence `raw/ARTEX-main/ARTEX-main/server/finding_verification.go:143`, `raw/Pentest-Swarm-AI-main/Pentest-Swarm-AI-main/internal/swarm/verify/verify.go:247`, `raw/ARTEX-CC-main/ARTEX-CC-main/tools/fact_verify.go:32`; proof classes `raw/Dark-Moon/mcp/api/proof_class.py:54`; MCP contract `raw/ARTEX-CC-main/ARTEX-CC-main/tools/tool.go:42-80`.
