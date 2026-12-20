# autonomous-cyber-defense-kernel-main — Ring-0 Triage

- Source root: `raw/autonomous-cyber-defense-kernel-main/autonomous-cyber-defense-kernel-main` (inspected read-only; tests not executed).
- Verdict: a compact Apache-2.0 Python reference for containment planning, decoy allocation, identity risk and alert correlation. Useful as design input and deterministic fixtures; the code is heuristic/demo-grade, not the "formal" or "optimal" system the README advertises.

## Purpose

Five pure-Python defensive solvers: multi-terminal attack-graph min-cut quarantine, Stackelberg-inspired honeynet/decoy allocation, a CFI hot-patch invariant checker, IAM privilege-graph deconfliction, and a temporal kill-chain correlator. It is an algorithmic toolkit, not a kernel or network enforcement system.

## Languages / build

- Python >= 3.10, standard library only, setuptools build (`pyproject.toml`; `README.md:157-186`).
- No services or native code. Run tests with `python -m unittest discover tests`; CLI with `python -m autonomous_cyber_defense_kernel.cli` (`README.md:188-218`).
- 12 unit-test functions exist under `tests/`; none were run during this triage.

## Top 8 reusable assets

| # | Asset | Evidence (under the source root) | What to reuse |
|---|---|---|---|
| 1 | Multi-terminal min-cut isolation | `autonomous_cyber_defense_kernel/core/attack_graph_mincut_isolator.py:30-148` | Adds super-source/sink, uses Edmonds-Karp BFS (lines 80-103), augments flow (106-115), then extracts edges crossing the residual reachable set (117-138). Good starting point for a `ContainmentPlan`. |
| 2 | Attacker-choice softmax + decoy payoff density | `autonomous_cyber_defense_kernel/core/stackelberg_honeynet_allocator.py:54-70` | `P_attack(s) = softmax(attractiveness * 2.5)` and payoff density `payoff / max(1, cost)` with a vulnerability term. Deterministic, easy to port. |
| 3 | Budgeted decoy selection + independent entrapment aggregation | `autonomous_cyber_defense_kernel/core/stackelberg_honeynet_allocator.py:72-102` | Utility-density greedy packing under `budget_limit`; per-subnet entrapment is `1 - product(1 - p_i)` (lines 87-102). Reuse shape, not the claim of optimal Stackelberg equilibrium. |
| 4 | CFI patch invariant checker | `autonomous_cyber_defense_kernel/core/cfi_binary_patch_verifier.py:34-86` | Checks branch displacement, injected target membership, caller-supplied alignment flag, and expected return site; produces a structured report. Useful as a preflight checklist only. |
| 5 | Identity privilege cycle/path scoring | `autonomous_cyber_defense_kernel/core/identity_privilege_deconfliction.py:30-133` | DFS cycle collection (30-55), per-low-privilege BFS toward admin tier (72-90), risk weights 5 for cycle edges and 10 for escalation-path edges (93-119). A useful graph-analysis blueprint. |
| 6 | Temporal kill-chain correlator | `autonomous_cyber_defense_kernel/core/kill_chain_causal_correlator.py:27-148` | MITRE tactic ordering (27-39), causal compatibility by bounded time delta, host or causal signature and non-decreasing stage (44-61), bounded forward search and greedy chain extraction (81-132). |
| 7 | Typed input/result contracts | `autonomous_cyber_defense_kernel/core/models.py:12-182` | `AssetNode`, `NetworkEdge`, `IsolationPlan`, `DecoyResource`, `BinaryPatchCandidate`, `DelegationEdge`, `SecurityAlert`, `CausalKillChainTree`, `CorrelationReport`; clean DTO names for serde/OCSF mapping. |
| 8 | Deterministic scenario generator / benchmark harness | `autonomous_cyber_defense_kernel/engine.py:31-258`; `autonomous_cyber_defense_kernel/cli.py:23-90` | Fixed-seed synthetic enterprise graphs/scenarios for all five solvers (`autonomous_cyber_defense_kernel/engine.py:37-40`, `88-90`, `120-236`). Reusable as golden test fixtures and for latency smoke tests. |

## License

Apache-2.0 (`LICENSE`; declared in `pyproject.toml`). Reuse/porting is permitted with attribution and a copy of the license. There is no separate `NOTICE` file in this checkout.

## Integration plan into qat-ring0

1. **Port the policy-relevant pieces, not the whole suite**, into host-neutral Rust:
   - `qat-ring0-deception::containment`: a `ContainmentPlan` planner using the min-cut structure (asset criticality, compromised/crown-jewel flags, business cost-to-sever). Treat the result as a recommendation.
   - `qat-ring0-deception::allocator`: decoy budget allocation with softmax weights and independent-entrapment aggregation. Add an exact small-budget DP/branch-and-bound and label the ACDK greedy path as heuristic.
   - `qat-ring0-deception::correlation`: optional temporal/tactic correlation for decoy and DNS-sinkhole events.
2. **Do not reuse the CFI or IAM "proof" claims as enforcement gates.** ACDK's CFI verifier consumes booleans supplied by the caller (`autonomous_cyber_defense_kernel/core/cfi_binary_patch_verifier.py:51,75`) and ACDK's IAM solver recommends every positive-risk edge (`autonomous_cyber_defense_kernel/core/identity_privilege_deconfliction.py:111-119`). Keep them advisory or reimplement with real proof obligations.
3. **Use the DTOs as the JSON/NATS boundary**: `AssetNode`, `NetworkEdge`, `DecoyResource`, `DecoyPlan`-like result, `SecurityAlert`, `CorrelationReport`; carry a policy/plan SHA-256 and UTC timestamp in the QAT envelope.
4. **Windows-safe gating**: these are pure algorithms, so they compile and run on Windows. They never call BPF. Any actual edge cut or decoy deployment must go through a separate `NetworkActionBackend` / `WorkloadRuntime`; if no Windows backend exists, emit an advisory `ContainmentPlan` with `enforced=false`. On Linux, a later adapter may translate approved actions into Aegis-BPF cgroup/IP rules; do not couple the planner to eBPF.
5. **Reuse the deterministic fixtures** for parity tests while porting; record expected severed edge IDs, costs, entrapment probability and warning signals. Do not treat README benchmark numbers as evidence for QAT.

## Truthfulness notes

- README language such as "mathematically proving" and "minimum feedback arc set" overstates the implementation. Specific examples: the decoy allocator is greedy, not an optimal bilevel solver (`autonomous_cyber_defense_kernel/core/stackelberg_honeynet_allocator.py:72-83`); the IAM solver has no minimality loop and does not verify the residual graph after revocations (`autonomous_cyber_defense_kernel/core/identity_privilege_deconfliction.py:111-119`); the CFI verifier performs arithmetic/boolean checks, not instruction decoding or formal proof (`autonomous_cyber_defense_kernel/core/cfi_binary_patch_verifier.py:34-75`); the kill-chain correlator inspects only the next 40 alerts and extracts one greedy chain per root (`autonomous_cyber_defense_kernel/core/kill_chain_causal_correlator.py:81-114`).
- The min-cut implementation uses a finite `INF = 1e9` for super-source/sink edges, reports `is_containment_guaranteed=True` unconditionally, and extrapolates cut cost from residual reachability without asserting flow/cut equality (`autonomous_cyber_defense_kernel/core/attack_graph_mincut_isolator.py:69-77`, `133-147`). A graph whose real cut exceeds the cap can therefore be misreported. Validate before operational use.
- `pyproject.toml` advertises "Production/Stable"; this triage treats the package as research/reference code.
