# How QAT compares — by category, not by logo

**QAT v2.2.0 · 2026-12-20 · product-shape comparison, not competitive research** (written at the v1.0.0 launch; v3 update note added 2026-12-28)

> **v3.0.0 update.** This page remains a category-level product-shape comparison. For a dated, source-backed review of specific projects and their public metadata, read [COMPETITIVE_LANDSCAPE.md](COMPETITIVE_LANDSCAPE.md) (snapshot 2026-12-28). Statements below that said Linux kernel enforcement was unverified, that no QAT zero-knowledge work existed, or that EAT/SCITT alignment was future-only have been corrected inline; the historical comparison still deliberately makes no vendor ranking.

QAT is an **Agent Flight Recorder**: a local, action-level, scope-enforcing record
whose proof anyone can verify offline. Adjacent tools solve adjacent problems, and
many of them are better than QAT at those problems. This page says what QAT does
differently, where it is the wrong tool, and how to compare any option (including
QAT) on evidence rather than adjectives.

> **Scope of this page.** This is not a vendor review. No products are benchmarked,
> named as inferior, or claimed to lack features we have not tested. Categories and
> product shapes change; verify current vendor documentation before procuring.
> QAT makes no "first" or "#1" claim: "flight recorder for AI" and "agent audit
> trail" are established phrases and several companies and standards efforts work in
> this space.

---

## 1. The one-line difference

| | Typical answer | QAT v2.2.0 |
|---|---|---|
| **Authority** | prompt instruction, API key, dashboard policy | signed, default-deny, expiring capability token checked by QAT code before a mediated action |
| **Evidence** | logs, spans, narrative report, screenshots | content-addressed, Ed25519-signed hash chain + parent DAG with required `observed` / `inferred` classes |
| **History** | query logs, re-run the agent | deterministic state reconstruction by record id, prefix, timestamp, or head |
| **Verification** | trust the vendor / the operator | signed Sijill `.qat-proof`; offline `qat proof verify`; no account, no server |
| **Trust root** | vendor cloud | the operator's local key — and that is also QAT's biggest limit |
| **Openness** | varies | Apache-2.0 core; format, verifier and benchmark published; raw logs included |

## 2. Adjacent categories

Each row is a general category, not a specific vendor.

| Category | What it is good at | What it does not, by itself, give you | QAT's relation |
|---|---|---|---|
| **Plain application logs / agent transcripts** | Fast to add, debuggable, familiar | Mutable; self-reported; no authority link; no determined tamper detection; no portable proof | QAT is the structured, signed alternative with a defined proof format and benchmark. It is not a full log platform. |
| **Observability / LLM tracing** | Spans, latency, token cost, prompt debugging, evaluation | Sampling and retention policies; usually mutable and operator-side; not built for offline third-party tamper detection or capability enforcement | Complementary. QAT focuses on the *authority + action + evidence* link and the proof receipt, not on tracing UX. |
| **Guardrails / policy engines** | Blocking or flagging bad inputs and outputs in real time | Often a policy decision without a portable, signed, replayable record of the decision and its outcome | QAT is the evidence side. A guardrail protects; QAT proves what was allowed and what happened at the mediated boundary. |
| **Cloud agent-governance / identity platforms** | Agent inventory, identity, SSO, lifecycle, posture, central dashboards | Evidence usually stays inside the platform and is not independently verifiable; portability and offline proof are not the core product | QAT is local-first and neutral. It produces a portable proof a governance system, auditor or client can check offline. No SSO/inventory in v1.0.0. |
| **SIEM / SOAR** | Correlating logs across the estate, detection, response workflows | Not action-level scope enforcement; not an offline-verifiable proof format; depends on log integrity upstream | Complementary. QAT exports a small, signed record that can be referenced from a SIEM. No SIEM connectors are shipped. |
| **Sandboxes / VMs / containers** | Hard isolation of code and network | Isolation says what *could not* happen; it does not say which authority was granted, what was observed, or produce an offline receipt | Complementary. QAT is a **seatbelt for mediated tools**, not a sandbox. Use both: VM/container for isolation, QAT for the signed record. |
| **Host/kernel runtime security (eBPF, syscall policy)** | Kernel-visible telemetry and enforcement | Not agent-scope-aware by default; not a portable signed proof; can be platform-specific | QAT measures and signs OS confinement evidence for mediated effects: Windows AppContainer/Job Object fields, and self-run Linux Landlock ABI 8 + seccomp + cgroup-scoped BPF-LSM evidence on Ubuntu 24.04 (v3.0.0). The Ring-0 host crate remains type-checked only. QAT is not a mature host-security product and does not replace one. |
| **Capability benchmarks / agent-safety evals** | Measuring whether agents can do tasks or whether attacks succeed | They measure capability or susceptibility, not whether a run is contained, recorded, replayable and tamper-evident | **QAT Bench v0** measures the recorder's own properties. It is not a capability benchmark and does not rank agents or vendors. |
| **Evidence standards (audit-trail drafts, transparency logs, supply-chain attestations)** | Common vocabulary, notice/transparency guarantees, software provenance | A format is not an implementation; none of them enforces agent scope or replays state | QAT is a working implementation with native formats (`qat-sijill/1`, Aegis receipts, `qat-attestation-binding/1`, `qat-passport/2`). `qat-attest` appraises EAT/CWT tokens under a pinned key (v3.0.0). External timestamping, in-toto/SLSA emission and SCITT transparency publication are not shipped claims. |

## 3. QAT versus "just write a log"

If your need is "keep a record", a log is cheaper. QAT is for when the record must be
**checked by someone who does not trust the operator**:

- **Canonical, content-addressed records.** Same bytes → same id; tampering any
  covered field breaks the digest and the signature. A plain log has no such self-check.
- **Chain of authority.** The scope token is signed; the decision and the evidence are
  in the same ledger as the action.
- **Evidence classes.** Observations and inferences are distinct types, not prose.
- **Replay.** Point-in-time state from the record log; no agent re-run.
- **Portable proof and verifier.** One `.qat-proof` file plus one command; no account.
- **A benchmark with raw logs.** QB-01..QB-04 quantify tamper localisation, replay,
  scope denial and transcript compliance; failures and blocked tasks are published.

QAT is **not** a log platform: it has no ingestion pipeline, no search index, no
retention/WORM tier, no SIEM connectors, no distributed storage, no SSO. If you need
those, pair QAT with them.

## 4. What QAT deliberately does not compete on

- **Vulnerability discovery, exploitation, fuzzing effectiveness.** QAT does not claim
  CVE counts or a place on CyberGym/ExploitGym. QAT Labs Preview has RE/fuzz/recon
  engines; they are not capability claims.
- **EDR/XDR, endpoint protection, network security.**
- **Identity and access management, SSO, agent inventories.**
- **Compliance certification, audit opinions, legal advice.**
- **A hosted cloud service, registry or notary.**
- **Finding whether an agent was "misaligned".** QAT checks authority and records
  boundary events; it does not read minds.

## 5. When QAT is a bad fit

Choose something else, or pair QAT with something else, if you need:

- **Hard isolation of arbitrary code now.** Use a VM/container/sandbox and egress
  controls. QAT is not a sandbox.
- **Enforcement across every syscall or socket.** QAT only sees QAT-mediated paths;
  Linux eBPF enforcement is unverified and Windows kernel enforcement does not exist.
- **A complete audit trail across an enterprise.** No SIEM integration, retention,
  legal hold, SSO, RBAC, or fleet dashboard. No coverage guarantee.
- **A compliance certificate.** OWASP mapping only; no EU AI Act conformity claim.
- **Independent third-party attestation of identity.** `qat proof verify` trusts the
  embedded key unless you pin it with `--public-key <64-hex>`; no external timestamp authority or transparency log is shipped yet (optional RFC 3161/Rekor/SCITT anchoring is planned for v3.1). `qat-attest` appraises EAT/CWT under a pinned key but does not verify hardware quotes or vendor endorsement chains.
- **Local natural-language reasoning.** No local LLM. Cloud routing needs an endpoint
  and key; the offline fallback is a deterministic brief, not a model.
- **A hosted service or managed retention.** QAT is local-first by design.
- **A hardened hostile-guest sandbox.** QAT's Linux Landlock/seccomp/BPF-LSM and QEMU netns/overlay runs are self-measured evidence on recorded hosts, not an audit and not a replacement for gVisor, Firecracker or a production VM boundary.

## 6. How to compare any option — including QAT

Ask for the receipt, not the adjective:

1. **Where is the boundary enforced?** Before the action, or after in a report? What
   does it cover? What bypasses it?
2. **What is the authority?** A prompt, an API key, a config allowlist, a signed token?
   Is it scoped, expiring, revocable? Who can mint it?
3. **Is the evidence tamper-evident without trusting the vendor's server?** What
   happens if one covered byte changes? Can you verify offline?
4. **Are observations and inferences separated?** Or is model reasoning presented as
   fact?
5. **Can you replay the state?** By record or timestamp? Without re-running the agent?
6. **What is the trust root?** Who holds the keys? Can the operator rewrite history?
   Is there an external anchor?
7. **What is the coverage?** Which tools/paths are mediated? Is incompleteness stated
   in the artifact?
8. **Is the claim measured?** Where is the raw log, the method, the commit, the date,
   the host, the failures, the blocked tasks?
9. **Is it open?** Can a second party run the verifier and the benchmark without
   permission?

QAT's own answers are the rest of this repository. Where the answer is "not yet", it
is written in [AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md) §7,
[THREAT_MODEL.md](THREAT_MODEL.md) §6, and [FAQ.md](FAQ.md).

## 7. The bet

QAT's bet is narrow: **the evidence layer for agent actions should be open, local,
action-level, scope-enforcing, evidence-classed and verifiable offline.** The category
may be called "Agent Flight Recorder", "agent audit trail", "agent governance" or
something else. Whatever it is called, the useful question is the same:

> **Agents act. QAT proves.** Can you show me the proof?
