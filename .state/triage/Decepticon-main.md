# Decepticon-main — Ring-0 Triage

- Source root: `raw/Decepticon-main/Decepticon-main` (inspected read-only; no build or test run).
- Verdict: **not** a decoy/honeypot runtime. It is a mature Apache-2.0 red-team agent whose reusable value for `qat-ring0` is orchestration governance: fail-closed rules of engagement, deterministic policy hashing, approval gates, objective graphs, workload lifecycle and an evidence hash chain.

## Purpose

Decepticon is an autonomous red-team platform with a LangGraph-based multi-agent runtime, CLI/desktop clients, sandbox/C2 workloads, Neo4j knowledge graph and skill library (`README.md:97-109`, `231-275`). Defensive "Blue Cell" runtime/sensor has moved to the separate AutoBot project (`docs/features/blue-cell.md:3-6`); "Offensive Vaccine" attack→defend→verify is a planned direction, not active code (`docs/offensive-vaccine.md:5`). A code search of the shipped packages/runtime/clients found no decoy/canary deployment module.

## Languages / build

- Python 3.13+ uv workspace (`pyproject.toml:2-10`, `38`) containing `decepticon`, `decepticon-core` and `decepticon-sdk`; LangGraph agent runtime and Docker Compose stack.
- Rust "Quantum Agent" preview: edition 2024, declared `rust-version = "1.100"` (`runtime/quantum-agent/Cargo.toml:2-5`); it is an opt-in source preview and does not yet replace Python (`README.md:97-101`; `runtime/quantum-agent/README.md:1-24`).
- TypeScript CLI/desktop clients, Go launcher, telemetry gateway and Docker workloads. Windows is a supported install target for the Python/Compose stack; the Rust `opscontrol.rs` client itself uses Unix sockets (`runtime/quantum-agent/src/opscontrol.rs:37`).

## Top 8 reusable assets

| # | Asset | Evidence (under the source root) | What to reuse |
|---|---|---|---|
| 1 | Fail-closed RoE model/evaluators | `packages/decepticon-core/decepticon_core/types/roe.py:50-150`, `507-645`; `packages/decepticon/decepticon/authorization.py:16-34` | `ScopeRule`, `MachineEnforcement`, `Decision`; deny-before-allow precedence: forbidden destinations → sensitive TLDs → out-of-scope → in-scope; empty/unconfigured scope refuses. Time-window and forbidden-command evaluators included. This is the strongest policy-input contract in the group. |
| 2 | Deterministic OpenShell policy compiler | `packages/decepticon/decepticon/middleware/policy_compiler.py:69-85`, `321-389` | `CompiledRoePolicy` carries policy dict, SHA-256 over canonical JSON, errors and warnings; refuses an unconfigured/empty scope and any rule wider than the parser; computes full policy+approval sandbox binding hash (373-389). Direct model for QAT's compiled-policy digest and admission binding. |
| 3 | OPPLAN objective DAG + facts | `packages/decepticon-core/decepticon_core/types/engagement.py:89-150`, `525-631`; `packages/decepticon/decepticon/middleware/opplan.py:124-152` | Objectives have `blocked_by`, `any_of`, `required_fact_ids`, `evidence_refs`, status transitions, revision and typed `PlanFact`s. Good schema for a `DecoyPlan` that is evidence-gated and safely replannable. |
| 4 | Human approval gate | `packages/decepticon/decepticon/middleware/hitl.py:80-145`, `179-258`, `290-470` | Request/decision records with `request_id`, redacted args, matched policy rule, timeout and default-on-timeout; file-backed request/decision JSONL transport (179-258); allow/deny/redirect outcomes. Reuse for destructive decoy actions and sinkhole changes. |
| 5 | Time-window and step-budget gates | `packages/decepticon/decepticon/middleware/time_window.py:42-55`, `89-145`; `packages/decepticon/decepticon/middleware/step_budget.py:67-134` | Check at run start and before each model call; pause with next-allowed time, or terminate without a checkpointer; step budget computes recursion limits and downgrades to final-answer-only. Deterministic execution limits for decoy runtimes. |
| 6 | Evidence hash chain / file sealing | `runtime/quantum-agent/src/evidence_chain.rs:7-72`; `runtime/quantum-agent/src/evidence.rs:15-16`, `81-122`, `177-248` | Canonical sorted-key JSON, SHA-256 record hashes chained from `GENESIS_PREV_HASH`, optional HMAC, append-only `chain-of-custody.jsonl` with file path/SHA-256/size/timestamp; verifier detects drift, missing files, broken links and HMAC mismatch. Matches QAT's chain-of-custody requirement. |
| 7 | OpsControl allowlisted workload lifecycle | `runtime/quantum-agent/src/opscontrol.rs:15-16`, `159-176`, `190-256`, `277-316` | Tools `ops_start`/`ops_stop`/`ops_status`/`ops_cleanup_engagement`; strict workload-name validation; engagement-scoped attribution; state-transition notifications. This is the closest existing pattern for launching/cleaning up decoy workloads. |
| 8 | OCSF-aligned event envelope | `packages/decepticon-core/decepticon_core/types/ocsf_event.py:46-95`, `100-135`, `164-232` | `OcsfEvent` with event/observed timestamps, severity, promoted correlation keys, provenance `Metadata`, `raw_data`, `unmapped`, observables and monotonic cursor. Strong Rust event-contract candidate; preserve raw record and separate inferred fields. |

## License

Apache-2.0 (`LICENSE`, `README.md:348-350`). Compatible with reuse/porting with attribution; review `THIRD_PARTY_LICENSES.md` and any vendored assets before redistribution. No copyleft issue in the files above.

## Integration plan into qat-ring0

1. **Port the policy input/compiler first** into a host-neutral `qat-ring0-policy` or `qat-ring0-deception` module: `ScopeRule`, `MachineEnforcement`, `Decision`, deterministic sorted policy rendering, `sha256` digest, and `CompiledPolicy { policy, hash, errors, warnings }`. Preserve the precedence and fail-closed behavior; do not relax the empty-scope refusal.
2. **Model a decoy as an OPPLAN-like DAG**: `DecoyObjective` with `blocked_by`, `required_fact_ids`, `evidence_refs`, revision and status; `PlanFact` records must carry a verified evidence path/hash. Dispatch only ready leaves; revoke facts to block dependents. Keep the schema separate from Decepticon's red-team ATT&CK/C2 fields.
3. **Use the HITL + time-window semantics as the approval layer**: two-phase request/decision, redacted arguments, default deny on timeout, allow/deny/redirect, engagement-scoped records, and pause when outside authorized/blackout windows. On Windows, replace the file-backed transport's POSIX assumptions with a Windows-safe path/ACL strategy and log decisions in the evidence chain.
4. **Adopt the evidence chain verbatim as a design** (`EvidenceRecord` with `path`, `sha256`, `size`, `sealed_at`, `prev_hash`, `hash`, optional `hmac`; UTC RFC3339). The same canonicalisation/hash primitive can cover policy digests, sinkhole decision records and decoy teardown receipts.
5. **Wrap decoy workloads in an allowlisted lifecycle**: port `ops_start/stop/status/cleanup_engagement` semantics to a Rust `DecoyWorkload`/`WorkloadRuntime` abstraction with strict workload names and engagement ownership. The current OpsControl transport is a Unix socket; on Windows use a localhost/named-pipe transport, and keep Unix imports behind `cfg(unix)`. If no adapter exists, return `Unsupported`; do not pretend a workload started.
6. **Use OCSF for the event boundary**: `EventEnvelope` carrying `event_id`, timestamps, severity, promoted keys (`src_ip`, `dst_ip`, `device_host`, request/trace IDs), `raw_data`, `unmapped`, plus QAT's `sha256` and `policy_revision`. This is the natural Rust API between DNS sinkhole, Linux BPF events and decoy telemetry.
7. **Do not port `middleware/roe.py`**: it is now an explicit deprecated pass-through (`packages/decepticon/decepticon/middleware/roe.py:1-14`); network scope is enforced by the OpenShell policy compiler, and time windows by `TimeWindowMiddleware`. Also do not assume the Rust runtime has feature parity: its own README calls it a preview (`runtime/quantum-agent/README.md:1-24`).

## Truthfulness notes

- There is no distributed decoy/honeypot subsystem here. Decoy placement must come from ACDK (or a QAT implementation); DNS sinkhole comes from DNSObelisk; Decepticon supplies orchestration, guardrails and provenance.
- `current Decepticon source retains operator/client integration, not a built-in ... Blue sensor` (`docs/features/blue-cell.md:3-6`); `/mode blue` requires the separate AutoBot package.
- `runtime/quantum-agent/src/opscontrol.rs` is Unix-socket bound (`std::os::unix::net::UnixStream`, line 37), so it is not directly Windows-portable; the Windows-safe path requires a new transport and backend.
- The Python HITL implementation is LangGraph middleware with explicit TODOs around event-log unification (`packages/decepticon/decepticon/middleware/hitl.py:295-306`); port the contract, not the framework coupling.
