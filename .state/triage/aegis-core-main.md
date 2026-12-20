# aegis-core-main — Ring-0 Triage

- Source root: `raw/aegis-core-main/aegis-core-main` (inspected read-only; no test run).
- Verdict: a simulation-first research demo for governance/uncertainty/audit reasoning, **not** a kernel-defense engine. Useful for policy-gate vocabulary and audit record shape only; its noncommercial license and demo-grade internals make it reference-only.

## Purpose

Public research release of "AEGIS", v2.0.9: formal-reasoning/governance/analysis experiments around authorization scope, safety tiers, Z3 constraints, JIT verification, explainable audit logs, hardware trace abstraction and a simulation driver. The README explicitly limits this public release to controlled simulation and excludes live-network execution or operational payloads (`README.md:17-47`). It is distinct from `Aegis-BPF`.

## Languages / build

- Python 3.11+, with an `environment.yml` pinning Z3 (`z3-solver`), NetworkX, Pydantic, Angr, Unicorn, Capstone, Pwntools, Textual and test/lint tools; no `pyproject.toml` or `setup.py`.
- README suggests `pytest tests/test_governance_compliance.py`, but that file does not exist in the checkout. CI installs a few packages and runs only a generated `force_pass.py` assertion (`.github/workflows/main.yml:22-31`); there is no meaningful automated verification gate here.
- No compiled artifacts; the repository also ships prebuilt binaries under `targets/` and committed `*.enc`/`*.key` demo files.

## Top 8 reusable assets

| # | Asset | Evidence (under the source root) | What to reuse |
|---|---|---|---|
| 1 | Scope certificate + engagement gate | `aegis/core/governance/aps.py:7-19`, `31-68`, `70-81` | CIDR membership check, missing-heartbeat/scope lockout, out-of-scope hard failure, and an installation-id/timestamp watermark concept. Use the shape for an explicit scope gate, not its security claims. |
| 2 | Tiered authorization with TTL cache and default deny | `aegis/core/governance/policy.py:10-69` | GREEN always, YELLOW logged, RED blocked on critical targets; cached RED approval expires after 300 s; unknown tiers deny (`aegis/core/governance/policy.py:30-69`). Good vocabulary for an approval gate; cache must be per-engagement and externally recorded. |
| 3 | Z3 action precondition/postcondition encoding | `aegis/core/logic/engine.py:24-68`; `aegis/core/logic/actions.py:5-25` | Boolean `EXEC_<action>` variables with implications from preconditions and to postconditions; feasibility is `solver.check()` with a 5 s timeout. A minimal pattern for encoding policy obligations; it is not a real bounded planning engine. |
| 4 | Three-state JIT truth value | `aegis/core/logic/uncertainty.py:5-60` | `TruthState {FALSE, TRUE, UNCERTAIN}` plus `UncertainBool`, probe callback and collapse-to-observed-truth behavior. Useful as a tri-state policy input model when telemetry is missing. |
| 5 | Decision/audit record + encrypted export | `aegis/core/governance/xai.py:8-57` | `DecisionNode` fields (`timestamp`, type, input, outcome, reasoning, confidence) and JSON proof-report/encrypted-log shape. This is close to QAT's required raw-fact-vs-inference provenance split. |
| 6 | Honeypot-likeness scoring model | `aegis/core/intelligence/honeypot.py:20-35`, `49-90`, `117-160` | Weighted passive signals (ISN-diff entropy, RTT variance, banner consistency, TTL) with adaptive active-probe escalation and veto at >0.5 active risk. A starting schema for decoy telemetry scoring, not a real probe implementation. |
| 7 | Directed asset/ACL/topology graph | `aegis/core/network/graph.py:5-68` | Pydantic `NetworkNode`/`NetworkACL`; NetworkX `DiGraph`; critical-asset lookup and shortest paths to crown jewels (52-66). Useful as a topology DTO, not as enforcement because `check_access` always returns True (41-46). |
| 8 | Normalized trace protocol + ring buffer | `aegis/core/tracing/hatl.py:11-29`, `31-71`, `73-141` | `TracePacket` normalization across Intel PT / ARM CoreSight packet kinds, a byte circular buffer with wrap handling, and a decoder dispatch skeleton. Only the structural protocol and bounded-buffer idea are reusable; the decoders are simplified simulations. |

## License

**PolyForm Noncommercial License 1.0.0** (`LICENSE:1-16`; `README.md:227-247`). This is not an OSI open-source license: commercial use and paid service use are prohibited, and copies must include the license and Safety Notice. Treat this repository as read-only research reference: do **not** copy its code, encrypted demo files or keys into `qat-ring0`; reimplement the concepts clean-room. If QAT is ever distributed for commercial advantage, this repo's code cannot be included.

## Integration plan into qat-ring0

1. **Use only concept-level patterns; do not vendor code.** Encode the following in QAT's own Rust types: explicit scope/allowlist gate with out-of-scope hard refusal; `GREEN`/`YELLOW`/`RED` decision tiers; default-deny for unknown actions; time-limited approvals; tri-state `Uncertain` evaluation (missing telemetry -> hold/deny, never implicit allow).
2. **Prefer already-stronger sources where available**: take scope precedence and canonical policy hashing from Decepticon's RoE evaluator/compiler, audit-chain hashing from Decepticon's evidence chain, and enforcement semantics from Aegis-BPF. Do not reproduce the demo's global 300 s static approval cache (`aegis/core/governance/policy.py:41-56`, `68-69`).
3. **Make `Uncertain` first-class in `qat-ring0` decisions**: a `PolicyDecision` should distinguish `Allow`, `Deny`, and `NeedsEvidence`; attach the source observation and a SHA-256 digest. Windows has no probe hooks from this repo, so uncertain means deny/hold, not "assume false and proceed".
4. **Audit records**: reuse the `DecisionNode` field shape but add UTC timestamps, engagement ID, policy revision/hash, raw observed inputs and a hash-chain link. Do not copy the key handling: `XAIEngine.export_encrypted_log` writes the Fernet key beside the ciphertext (`aegis/core/governance/xai.py:43-57`).
5. **Windows-safe gating**: all of the above is host-neutral; no BPF or Linux dependencies. Any Z3-based proof or honeypot probe must be an optional research subprocess, not on the hot path. `qat-ring0` must still compile and run with its own policy engine if this repo is absent.
6. **Decoy use**: only the `HoneypotDetector` scoring schema could influence decoy realism/feedback; do not treat its weights or hard-coded probe results as validated. Use ACDK for decoy placement and Decepticon for lifecycle/approval.

## Truthfulness notes

- The public release is simulation-first (`README.md:17-47`); `TPMGuard` raises `NotImplementedError` outside simulation (`aegis/core/crypto/tpm_guard.py:33-37`); `QuantumStack` fills keys/ciphertext with `os.urandom` rather than real KEM operations (`aegis/core/crypto/quantum.py:13-53`).
- `HoneypotDetector` active probes return fixed scores (`aegis/core/intelligence/honeypot.py:94-113`), `_analyze_ttl` is incomplete (62-79), and `NetworkGraph.check_access` is a stub (41-46). `ReasoningEngine.analyze_feasibility` accepts `max_depth` but never unrolls it (`aegis/core/logic/engine.py:45-63`).
- `AbusePreventionSystem` calls itself a signed scope certificate but only does CIDR checks and a local timestamp "heartbeat"; there is no signature or remote attestation (`aegis/core/governance/aps.py:7-46`).
- Given the dummy CI test and absent README test file, do not cite this repo as verified.
