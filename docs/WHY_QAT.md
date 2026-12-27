# Why QAT matters to frontier labs and hard systems engineers

**Status:** strategy/vision memo · 2026-12-27 · not a product claim  
**One line:** The agent economy needs an evidence layer that a stranger can recompute. QAT is a working seed of that layer; this page says why the problem is hard enough to deserve frontier attention, what would make adoption explode, and what is still unbuilt.

## 1. The problem is not “more agent features.” It is missing evidence.

Agent products now plan, call tools, edit files, run code, browse, send messages and move money. The market has:

- **Pre-action gateways** that decide before dispatch (allow/deny, budgets, credentials).
- **Agent harnesses** that show a session, with logs and approvals.
- **Post-hoc observability** that collects traces and alerts.

Each is useful. None of them gives a third party a portable answer to:

> **What did the action actually change, under whose authority, under what policy, with what human decision, and can I recompute that answer without trusting the vendor dashboard?**

The June 2026 Fable 5 dispute is the same gap at the model/safety layer: a claimed jailbreak, a vendor denial, screenshots, a leaked prompt and a 19-day export-control suspension; no shared reproducible protocol to evaluate the claim. That episode is not a reason to “jailbreak harder.” It is evidence that **AI claims need an evidence format**. QAT's research on this is in [`research/11-pliny-liberation.md`](../research/11-pliny-liberation.md), and the proposed next surface is [`AI_REDTEAM_EVIDENCE.md`](AI_REDTEAM_EVIDENCE.md).

## 2. What is genuinely hard here

This is why the problem attracts systems, cryptography, PL and security engineers rather than only prompt engineers:

1. **Effect semantics.** A transaction must decide what counts as an effect: file content, mode, xattr, rename, process, socket, message, payment, browser action, model call. File content is the easy case. A typed effect algebra, adapters and coverage claims are years of careful work.
2. **Atomicity without a database.** Commit spans files, processes and external services. Aegis v0 uses optimistic preconditions, rollback and rollback-detection; it is not crash-atomic. A write-ahead intent journal, recovery, compensation and exactly-once boundaries are open systems problems.
3. **TOCTOU and path identity.** A commit that checks a path then writes it can be raced (the OS red team found a Windows junction-swap exploit in our first build; it is fixed with directory locks on Windows, not yet on Unix). Handle-relative operations, `openat2`, file IDs and capability-safe filesystems are the real fix.
4. **Confinement that is honest.** AppContainer/Job Object, Landlock + seccomp, Firecracker/gVisor, eBPF LSM, WASM/WASI and TEEs have different guarantees. “Sandboxed” is meaningless without a stated backend, observation boundary and failure mode. Aegis reports `enforced` per child and refuses unconfined validity; it still trusts the host.
5. **Verifier parity.** A Rust verifier, a browser verifier, a Python SDK and a hardware-attested verifier must agree bit-for-bit on canonical JSON, hash domains, case folding, integer ranges and malformed input. Divergence is a security bug. We found and fixed one hash-binding gap in the browser verifier; independent implementations remain open.
6. **Multi-agent composition.** Per-call gates miss a “pack hunt”: each agent does something allowed, and the union is not. `qat aegis compose` is a first deterministic aggregate report (cumulative budgets, duplicate paths, actor allowlist); it is not yet a signed proof, a live pre-action gate, a semantic solver or a causal DAG.
7. **Human and institutional finality.** A signature proves a key signed, not that the person was competent, independent, uncoerced or backed by a remedy. Authority receipts, quorum, conflict-of-interest declarations, appeals, SLA and insurance are institutional design, not a button.
8. **Privacy and selective disclosure.** Evidence can leak secrets and dangerous details. We need redaction that survives verification, commitments/selective openings, threshold access and jurisdiction-aware retention. `qat-zk` is commitment-based selective disclosure, **not** zero-knowledge.
9. **Trust anchors.** Local Ed25519 proofs can be rewritten by a compromised host. RFC 3161, SCITT/COSE receipts, CT-style transparency logs, C2SP witnesses, key transparency, PQ hybrid signatures and TEE attestation are the anchor stack. None is shipped in Aegis v0.
10. **Claim evidence for AI safety.** Evaluating a capability/jailbreak claim needs target version, prompts, negative controls, baseline comparison, raw-output digests, judge provenance and independent replication. That is a different evidence object from an agent effect receipt, and it may matter more to labs and regulators than either.

## 3. Why a frontier lab should pay attention

Not because QAT is “another agent product.” Because a lab that ships agents and safety claims needs:

| Lab need | QAT contribution (today or as a clear next step) |
|---|---|
| Agent control that is measurable | A trial/commit boundary, per-child confinement report, effect diff, policy verdict and replayable proof – a testbed for what a control actually stopped or allowed |
| Composition / multi-agent safety | A policy language over the union of committed effects; first implementation and tests; a path to signed, live composed decisions |
| Safety-claim disputes | A concrete design for reproducible AI red-team claim receipts (not shipped); a neutral evidence format rather than screenshots and press statements |
| Model/prompt provenance | Optional attachment point for FlashProve/TEE/model-weight/tool-manifest digests; currently explicit future work, not conflated with effect proof |
| Evaluation integrity | Proof-carrying test/benchmark outputs and a verifier that recomputes claims; evidence engine with signed receipts and fail-closed claim gates |
| Deployment trust | A path from local lab evidence to enterprise/insurer-readable bundles with independent verifiers and witnesses |
| Public trust | Open spec, open test suite, published red-team findings and remediation – including what remains broken |

A lab does not need to endorse QAT to use it: it can adopt the format, build an independent verifier, or invite a red team against the model. The ask in [`docs/launch/ANTHROPIC_BRIEF.md`](launch/ANTHROPIC_BRIEF.md) is a technical review and a bounded pilot, not funding or a badge.

## 4. Why the internet should use it

What would make adoption explode is not a louder README. It is a stack of **low-friction reasons to adopt**:

1. **A 60-second proof moment.** `qat aegis demo`, or the live [Proof Theatre](https://gptdiamondsridge-gif.github.io/qat/aegis.html), where a visitor replays effects and tries to forge the proof in the browser.
2. **One command to check evidence.** `qat aegis verify bundle.json` or `qat proof verify` on Windows/Linux/macOS; no account, no cloud.
3. **One integration for tool ecosystems.** `qat wrap` / `qat proxy` / `qat proxy-http` in front of MCP servers; a Claude Code plugin + skill; MCP-native Oracle tools.
4. **A CI primitive.** Verify evidence bundles and attach release receipts on every build; fail closed when a claim lacks a receipt. (A reusable GitHub Action and pinned CI key are roadmap items; the local evidence engine is in tree.)
5. **A format others can implement.** Canonical hash domains, conformance fixtures, independent verifiers in Rust, JS/WASM (and eventually Python), test vectors and error vocabularies.
6. **Evidence that maps to existing systems.** SCITT/COSE, in-toto/SLSA, AP2/x402, C2PA, RFC 3161 and bug-bounty/disclosure workflows; interoperate instead of inventing a parallel universe.
7. **A benchmark with negative results.** AEGIS-Bench: allowed work vs blocked effects vs false blocks vs verifier agreement vs time-to-reproduce; publish failures and unfiltered results.
8. **Public adversarial review.** A red-team report with exact repro scripts and a remediation table; then an external review with published findings.
9. **Real design partners.** Gateways, harnesses, agent managers and red teams who can test whether the object is useful before a paid product exists.
10. **A credible economic layer.** Free open core; paid Oracle/Witness/enterprise/insurance integration only after independent review and real testimonials; no token, no custody, no “we’ll insure it” without a licensed insurer.

**Standards route (from list feedback, 2026-12-21):** Jon Geater (SCITT list) confirmed the Sijill/Aegis format is **not SCITT work** and the SCITT list is the wrong venue. The appropriate route for a new security-related draft is **SECDISPATCH/DISPATCH**, or the **Independent Submissions Stream** for an Informational format. The SCITT list is experiencing bot-like/off-topic traffic; do not automate list posts. No IETF submission exists or is claimed. See [`docs/specs/README.md`](specs/README.md).

## 5. What “going all out” should mean here

A credible plan has three tracks running together, with published evidence at each rung:

**Track A — harden the evidence primitive (now):**
- Metadata-aware tree schema v2; safe commit normalization; handle-relative commit on Unix; crash-atomic intent journal and recovery.
- Signed composition receipts; verified `qat aegis verify-composition`; live composition gate in a harness/gateway.
- Independent implementation and parity vectors; Python verifier; malformed-input fuzzing; formal/spec links for canonicalization and verdict tables.
- External red-team engagement and public findings.

**Track B — make the claims surface useful (next):**
- AEGIS-Bench with reproducible negative results and a baseline.
- AI red-team claim receipt prototype; target/model/prompt/baseline/negative-control/raw-output digests; judge provenance and replication status.
- Real pilot with a gateway/harness and a red team; two-sided evidence checks.
- Optional model/inference attachments (FlashProve/TEE/weights/adapter digests) without pretending they prove effects.

**Track C — make it legible to the world (parallel):**
- Live Lens, overview page, claims ledger, press kit, technical paper/engineering blog, demo film/GIF, founder/STEADYWORK narrative.
- Distribution: Claude plugin/skill, MCP registries, GitHub Action, package/release artifacts, standards/community review.
- Clear disclaimers, no fake endorsements, no superlatives, no unverified revenue/audit claims.

## 6. Milestones that would justify attention

These are targets, not claims:

| Horizon | Milestone | What it proves |
|---|---|---|
| 0–30 days | Let anyone reproduce the live demo and PR; external red-team review of Aegis; two independent verifier implementations for the core receipt; signed composition receipt + verifier; AEGIS-Bench v0 with raw results | The artifact is real, independently checkable and interesting to hostile reviewers |
| 60–90 days | Two real design-partner pilots (gateway/harness + red team/insurer-adjacent); one published conflict/negative result; CI key pinned; SCITT/RFC 3161 anchor prototype | The object has external use and survives contact with real workflows |
| 6–12 months | Independent implementations in at least two languages; witness network prototype; typed network/payment/computer-use adapters; AEGIS-Bench v1; claim-receipt pilot with a lab or red-team collective; IETF/SCITT profile discussion or personal draft | It is a standard-shaped ecosystem, not a single repo |
| 2–3 years | Neutral evidence layer used by multiple labs/gateways/auditors; verified human finality network with real authority and remedy relationships; published research; sustainable support model | The evidence layer exists as infrastructure and someone other than the original author relies on it |

What would make frontier labs “super-attentive” is not a dramatic narrative. It is a reproducible result that changes a release, a safety evaluation, or a disputed claim. That is the bar QAT should aim at.

## 7. What we do not do to get there

- No jailbreak payloads, no “liberated model” framing, no safety-bypass playbooks.
- No fabricated audits, endorsements, customers, partnerships, revenue, benchmarks or standards status.
- No pretending that fixing a Windows exploit or adding a composition report solves the whole problem.
- No taking the unaudited v0 as a production boundary.
- No exploitation of disabled security controls or someone else's account.

The honest pitch is simple: **we are building the evidence layer, we publish the failures, and we invite the people who can break it.**
