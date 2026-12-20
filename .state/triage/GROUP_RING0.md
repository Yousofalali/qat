# Ring-0 Group Synthesis — qat-ring0

**Inputs:** the five Wave-1 triage reports in this directory. **Bottom line:** Aegis-BPF supplies the real enforcement model; DNSObelisk supplies DNS-exfiltration semantics and the only true NXDOMAIN sinkhole; ACDK supplies containment/decoy *planning* algorithms; Decepticon supplies the orchestration, approval, hash-chain and event contracts. None of the five provides Windows kernel enforcement, and none provides a complete decoy runtime. `qat-ring0` must therefore be a host-neutral policy/orchestration crate with an optional Linux eBPF adapter, not a port that pretends to enforce on Windows.

## Reference architecture

```
host-neutral qat-ring0-core ── policy compile/hash ── decision + event + evidence contracts
        │
        ├── qat-ring0-dns ── user-space DNS sinkhole (Windows + Linux)
        ├── qat-ring0-deception ── decoy plan, approval, TTL, workload lifecycle
        └── cfg(target_os = "linux") + feature linux-bpf
                 └── Aegis-BPF daemon / optional DNSObelisk-derived TC sidecar
```

- **Policy pipeline:** canonical policy -> validate/conflict lint -> SHA-256 identity -> capability preflight -> stage immutable generation -> single active-generation flip -> emit events -> dedupe/TTL expiry. Aegis-BPF's two-slot `active_slot` switch refuses an incomplete map set and leaves the previous generation enforcing on staging failure (`raw/Aegis-BPF/src/policy_slots.cpp:243-348`). This is the reload invariant QAT should copy.
- **Decision order:** explicit engagement scope/out-of-scope and forbidden destinations first, then deny rules, cgroup-scoped denies, survival allowlist, allow-cgroup/verified-exec exemptions, then audit/enforce (`Aegis-BPF.md`; `Decepticon-main.md`, RoE `evaluate_target`). Unknown or missing evidence must be `NeedsEvidence`/deny, never implicit allow.

## 1. BPF-LSM policy

Aegis-BPF is the only real kernel-enforcement source: file and network LSM hooks return `-EPERM`; `KernelFeatures` gates `Full` / `AuditOnly` / `Disabled`; a signed bundle binds policy SHA-256, version, expiry and Ed25519 signature; `EventDeduper` and `TtlRegistry` bound event/state growth. QAT should port the *policy model*, parser/conflict semantics, bundle verification, capability vocabulary, two-slot commit and dedupe/TTL. Do not claim Linux code on Windows: `qat-ring0-linux` should be target-gated, capability-probed, and expose `Unsupported` elsewhere. On Windows, policy evaluation returns advisory decisions/events with `enforced=false`; real Windows enforcement (WFP/ETW) is a separate future backend, not part of this extraction.

Governance is a pre-action gate, not a second kernel: use Decepticon's fail-closed RoE/target/time-window precedence and deterministic policy hash (`raw/Decepticon-main/Decepticon-main/packages/decepticon/decepticon/middleware/policy_compiler.py:321-389`). aegis-core's scope/tier/default-deny/TTL vocabulary is reference-only under PolyForm-NC; its demo code must not be vendored.

## 2. DNS sinkhole

- DNSObelisk's PowerDNS Lua `preresolve` is the only actual sinkhole: match blocked domains by SLD suffix trie, set `NXDOMAIN`, return true (`raw/DNSObelisk-security/DNSObelisk-security/infrastructure/pdns/scripts/block.lua:223-260`, `295-338`). The eBPF path is different: it parses DNS wire data, applies label/record heuristics, then forwards benign traffic and redirects suspicious/malicious traffic to a userspace bridge (with malicious traffic DNATed to a malicious address); it does not forge DNS answers (`raw/DNSObelisk-security/DNSObelisk-security/kernel/dns_tc.bpf.c:1673-1699`, `444-461`). TCP packet processing is forwarded (`raw/DNSObelisk-security/DNSObelisk-security/kernel/dns_tc.bpf.c:2303-2304`); TCP ML lives in the PowerDNS path.
- QAT should share one host-neutral `DnsSinkPolicy`: explicit allow/out-of-scope, deterministic suffix/label features, optional ML as corroboration, final verdict `Allow | NxDomain | Sinkhole | Drop | Audit`. Default sinkhole response is **NXDOMAIN with explicit TTL**, not a forged A record. Use a suffix trie and bounded TTL LRU as in DNSObelisk. Windows: a user-space DNS listener/resolver adapter. Linux: optional TC/XDP/cgroup or PowerDNS adapter, behind the same interface and capability gate. Preserve raw query fields and feature/verdict provenance; never let the ONNX model alone block.
- DNSObelisk is AGPL-3.0 with inconsistent per-file MIT text; implement clean-room. Do not carry hardcoded Postgres credentials/broker hosts or committed binaries.

## 3. Decoy orchestration

There is no full decoy deployment engine in the group. ACDK contributes attack-graph min-cut containment, softmax attacker model, greedy budgeted decoy allocation and independent-entrapment aggregation (heuristics, not optimal). aegis-core contributes only an advisory honeypot-likeness scoring concept (and is PolyForm-NC). Decepticon contributes the orchestration substrate: OPPLAN objective DAG/facts, HITL approval, time-window/step budgets, OpsControl allowlisted workload lifecycle and the evidence hash chain; its Blue runtime moved to AutoBot and "Offensive Vaccine" is planned (`Decepticon-main.md`).

Proposed loop: DNS/EDR signal -> `DecoyPlan` (selected lure candidates, budget, expected entrapment, expiry) -> HITL approval -> allowlisted `WorkloadRuntime` start -> decoy/DNS telemetry -> evidence chain -> TTL reaper/cleanup. Windows can implement `WorkloadRuntime` with local processes/Job Objects or Docker Desktop; Linux can use the OpsControl/container model. If no backend exists, emit a plan only. Link containment recommendations from ACDK to Aegis policy only as an explicit, approved translation.

## 4. Candidate Rust API surface

| Crate | Candidate types | Source semantics |
|---|---|---|
| `qat-ring0-core` | `PolicyDocument`, `PolicyRule`, `PolicyRevision`, `CompiledPolicy`, `PolicyDecision`, `PolicyBackend`, `EnforcementCapability`, `PolicyEvent`, `EventDeduper`, `TtlRegistry` | Aegis-BPF policy/bundle/slots/dedupe + Decepticon RoE/hash |
| `qat-ring0-dns` | `DnsQuery`, `DnsVerdict`, `SinkholeResponse`, `DnsSinkPolicy`, `DnsSinkBackend`, `DomainSuffixTrie`, `TtlLru`, `DnsObservation` | DNSObelisk wire/feature/sinkhole/cache semantics, clean-room |
| `qat-ring0-deception` | `ScopeRule`, `MachineEnforcement`, `DecoyObjective`, `PlanFact`, `ApprovalRequest`, `ApprovalDecision`, `DecoyPlan`, `WorkloadRuntime`, `ExecutionWindow` | Decepticon OPPLAN/HITL/opscontrol/time-window + ACDK allocator |
| `qat-ring0-evidence` | `EventEnvelope`, `EvidenceRecord`, `EvidenceChain`, `EvidenceVerifier` | Decepticon OCSF envelope + SHA-256 canonical chain-of-custody |
| `qat-ring0-linux` (`cfg(target_os="linux")`, feature) | `KernelProbe`, `BpfBackend`, `SlottedPolicy`, `RingBufferDecoder`, `DnsTcBackend` | Aegis-BPF hooks/probe/slots/events; optional DNSObelisk TC path |

Every event/decision should carry `schema_version`, UTC timestamp, policy SHA-256/revision, backend/capability, raw observed fields and a separate inference/verdict field (confidence where applicable). Approval and evidence records use the canonical sorted-JSON hash chain from Decepticon (`raw/Decepticon-main/Decepticon-main/runtime/quantum-agent/src/evidence_chain.rs:7-72`).

## 5. Windows-safe gating and delivery order

1. **Default workspace = host-neutral.** No Clang/libbpf/bpftool/Go dependency on Windows; `qat-ring0-linux` is excluded from default members or fails only via an explicit `cfg`/feature. Windows CI runs `cargo check/test` for policy, DNS user-space and decoy contracts. Linux CI runs the BPF build and `Full`/`AuditOnly`/`Disabled` preflight tests.
2. **No fake success:** Windows `Unsupported` is not `Full`; a missing Linux sidecar is not "blocked". DNS/decoy user-space backends may be real, but report their backend and `enforced=false` for kernel semantics.
3. **Port order:** policy types + deterministic hash + evidence envelope -> dedupe/TTL -> ACDK planner/allocator fixtures -> user-space DNS sinkhole -> decoy lifecycle/approval -> Linux backend. Parity-test the Rust policy parser against Aegis-BPF and feature vectors against DNSObelisk fixtures; do not copy unwired Rust parsers as trusted code.
4. **License gate:** Apache-2.0 allows Aegis-BPF, ACDK and Decepticon ports with attribution/NOTICE. DNSObelisk is AGPL-3.0: clean-room only. aegis-core is PolyForm-NC-1.0.0: reference only; no code. Keep an explicit provenance table before merge.
