# QAT Aegis — The Evidence Layer for the Agent Economy

**Intent is a claim. Effect is evidence.**

**White paper v1.0 · preview · 27 December 2026 · Aqaba, Jordan**  
**Canonical repo:** <https://github.com/Yousofalali/qat> · **PR:** <https://github.com/Yousofalali/qat/pull/83>  
**Live Proof Theatre:** <https://yousofalali.github.io/qat/aegis.html>  
**Status:** working preview and research agenda. Not an audit, not a production boundary, not a standard. Every claim below is bounded by [the claim ledger](AEGIS_CLAIMS.md).

---

## Abstract

Autonomous agents now edit repositories, run builds, call tools, browse, send messages and move money. The market has gateways that decide **before** an action and logs that describe it **afterwards**. Neither gives a third party a portable answer to the question that matters when something goes wrong: *what changed, under whose authority, under what policy, with what human decision, and can I recompute that answer without trusting the vendor?*

Call-time authorization and post-execution evidence are different objects. A short-lived token, a sender-constrained proof or a gateway allow decision can establish that a call was permitted; once the token expires, it does not by itself give an offline, portable record of what the action actually touched. Aegis is the post-execution half: a receipt that binds what was observed to the action, policy, commit state and ledger, and remains verifiable after the authorization token is gone.

QAT Aegis turns a consequential action into an **effect transaction**: the action runs inside a bounded trial, the real effects are observed, a deterministic policy rules on those effects, allowed effects are committed or rolled back, and everything is sealed into an offline-verifiable proof that a browser can replay. Around that kernel sit a proof-of-finding harness for MCP (Probe), signed human escalation (Oracle), a browser Proof Theatre (Lens), proof-carrying release evidence (Continuum), and a first composition report for pack-hunt patterns across transactions.

This paper states what is shipped, what is only a design, and why the next step is larger than a receipt format. The hundredfold thesis is not “more features.” It is a change in the unit of trust: from **vendor assertions** to **recomputable evidence** for machine actions, safety claims and human exceptions. If that shift happens, the evidence layer becomes infrastructure for gateways, labs, red teams, auditors and insurers. If it does not, QAT remains a useful reference implementation. We publish the falsifiers either way.

---

## 1. Two evidence gaps

### 1.1 Agent actions: logs are not effects

An agent can produce a clean trace while the world is different from what the trace suggests. A tool returns “success”; a command writes outside its intended directory; a multi-file edit fails halfway; a browser action changes state that no text log captures. Vendor dashboards show what their own recorder saw. A buyer, auditor, insurer or incident reviewer has to trust that recorder.

Pre-action gateways are valuable, but they stop at the decision boundary. They can say “this call was allowed by policy.” They cannot prove what was later committed. Post-hoc observability can say “this is what we logged.” It cannot let a stranger recompute an effect root, a policy verdict and a commit state from portable evidence.

The missing object is an **effect transaction**: a record whose subject is the change in the world, not the model’s story about the change.

### 1.2 Safety claims: screenshots are not a protocol

The June 2026 Fable 5 episode is the clearest recent example at the model/safety layer. A researcher claimed a bypass; a vendor disputed it; screenshots, an alleged internal system prompt, press statements and internal reviews circulated; the U.S. Department of Commerce imposed export controls on 12 June 2026 and lifted them on 30 June; Fable 5 was redeployed with changes; a four-axis severity rubric was discussed but not published at the time. Independent outsiders could not reproduce either side from a shared protocol.

Our research on the episode is in [`research/11-pliny-liberation.md`](https://github.com/Yousofalali/qat/blob/main/research/11-pliny-liberation.md). We do not adjudicate whether a “true” breach occurred; the public record is contested. The structural lesson is not “believe the attacker” or “believe the vendor.” It is that **a claim about model safety needs an evidence object**: target version and configuration, protocol, negative controls, baseline comparison, raw observation digests, judge provenance, replication status and explicit non-claims. That is the same discipline as an effect receipt, applied to a different subject.

The Fable 5 dispute and the agent-action gap are two doors into one missing layer: **evidence under disputed claims**.

---

## 2. What is shipped now

This paper separates what exists in the branch from what is a plan.

| Component | What it is | Status and evidence | Honest boundary |
|---|---|---|---|
| **Aegis kernel** | Snapshot → confined trial → real-effect diff → deterministic policy → optional commit/rollback → signed receipt and tree manifests | In tree; 48 Aegis tests on Windows (22 unit + 15 integration + 11 composition); demo and two release smoke bundles produced and verified | Regular-file content only; recorder trusted; optimistic, not crash-atomic commit; metadata not an effect |
| **Optional authorization binding (preview)** | Optional `authorization` object on the Aegis receipt: kind (`wag-token` or `agent-passport`), `sha-256`, a 64-lowercase-hex SHA-256 digest of the artifact, and optional unverified `action_id`/`issuer`; covered by receipt id, transaction node and Sijill signatures; strict verifier flags can require and match it | Implemented optionally; 48 Aegis tests (22 unit + 15 integration + 11 composition), CLI smoke; see [AUTH_BINDING.md](AUTH_BINDING.md) | **Hash commitment only, not token/passport validation or an authorization decision.** No signature, issuer, audience, expiry, revocation, DPoP, nonce, action-id-equality or issuer-pinning check; optional unless a verifier uses strict flags; unbound receipts still verify at 14 checks and bound at 15; not the full proposed `qat-authorization-binding/1` / receipt-v2 profile; a low-entropy secret may be guessable from its digest |
| **Lens / Proof Theatre** | Browser replay; WASM Sijill ledger verification; WebCrypto recomputation of receipt, roots, diff, policy and bindings; tamper lab | Live; 40 checks including headless Chromium and Rust/JS differential; live assets verified; sample shows 15 checks passing | Companion verifier; integers capped at 2^53−1; not a separate audit |
| **Probe** | Deterministic stdio-MCP corpus, canary-effect oracle, minimization/redaction, signed proof-of-finding | In tree; 36 tests; vulnerable fixture confirms a canary leak, hardened fixture yields zero findings | Local authorized fixtures; 18-case corpus; no CVE/CNA, severity, full scanner or proof of absence |
| **Oracle** | `human.escalate_signed` and related MCP tools; separate request/operator Ed25519 keys; risk tiers; TTL; offline verification | In tree; 47 checks; end-to-end MCP handshake | Local single-operator prototype; no quorum, stake, SLA, trusted time or hardware attestation |
| **Compose** | Aggregates effects from verified, committed bundles; cumulative file/byte/actor/transaction/duplicate policy | In tree; 11 tests; CLI smoke on two committed bundles | Deterministic report, not a signed proof; post-hoc, not a live gate; no semantic composition |
| **Continuum** | Claims as code, signed verification receipts, fail-closed gate, deterministic changelog | In tree; 56 tests; clean-tree evidence bundle passes all required checks and claims; ephemeral demo key | No L2/L3/L4; not anchored; self-tests only |
| **Remote MCP gate** | `qat proxy-http` behind the same `tools/call` gate; narrow `qat wrap` support | In tree; 5 end-to-end tests; 137 CLI library tests in the current tree (including 9 HUD tests) | Not an HTTP server; no OAuth/SSE; see docs |
| **Developer surfaces** | Live Aegis HUD (`qat aegis-hud`), thin Python client, Node client, drop-in Python/Node guards, framework adapter patterns, composite GitHub Action, offline release verifier | HUD unit-tested and run against real samples; Python guard 12 tests, adapter/dispatcher 4 tests, Node client 8 tests; Python client tests against the real CLI; release zip verified via `scripts/verify-release.ps1`; Action in tree | The HUD is a local self-check, not a signed report or external audit; the Python client is a convenience wrapper, not an independent verifier; guards are process-level for routed calls, not syscall interception; framework wiring is sample-only and was not run against installed frameworks; the Action is not on the Marketplace and has not been exercised in hosted CI |
| **AEGIS-Bench v0** | Self-measurement harness for the test suites, verifier, tamper sample, composition and published red-team regression scripts | In tree; all 11 local scenarios passed on Windows at `4e57506`; see [`bench/aegis-bench-v0/`](https://github.com/Yousofalali/qat/blob/main/bench/aegis-bench-v0/README.md) | Not a competitive benchmark; no independent reproduction; not the full AEGIS-Bench |
| **Attack range and split-screen proof** | Reproducible evidence-layer attack range: mutations of signed bundles run against the real verifier, plus a video generated from the raw results | In tree; every attack case was rejected, the untouched control verified and all verifier checks were exercised on one Windows host; see [`aegis-attack-range.html`](aegis-attack-range.html) | Evidence-layer mutations, not OS sandbox escapes; no key pin; self-measurement only; not an audit or competitor comparison |
| **Adversarial review** | Internal red team with exploit scripts and remediation | Four critical Windows issues found and fixed; original exploit scripts rerun and blocked | Residual Unix commit race, metadata, tool-parent directory, trusted recorder; no external audit |
| **AI red-team claim receipts** | Design brief for reproducible safety-claim evidence | Design only: [`AI_REDTEAM_EVIDENCE.md`](AI_REDTEAM_EVIDENCE.md) | Not implemented |

**One command:** `qat aegis demo` produces an allowed commit and a blocked-before-apply attempt, writes two signed bundles and verifies them under their generated keys. **One live proof:** open the [Proof Theatre](https://yousofalali.github.io/qat/aegis.html), replay the effects and try to forge the proof.

---

## 3. The primitive: an effect transaction

An effect transaction has five parts:

1. **Intent and authority.** What was asked, by whom, under which scope and policy. In v0 the Aegis receipt records a command digest, actor label, workspace reference and the policy. Scope tokens and richer authority receipts are outside the current Aegis path; an optional preview hash-only authorization digest can be attached to the receipt, but it is a commitment, not token validation.
2. **Trial.** The action runs in a copy of the observable workspace under OS confinement when available. The child does not see the real workspace or the effective QAT home; unconfined runs are recorded but do not verify as Aegis transactions.
3. **Observed effect set.** A deterministic diff of file creates, modifications and deletions, with SHA-256 and BLAKE3 digests. This is the subject of the proof; the command text is not.
4. **Verdict.** A declarative policy evaluates the effects, not the prompt. The policy and its hash are inside the receipt.
5. **Settlement.** The caller may request commit. Windows obtains ancestor locks without delete sharing, checks optimistic preconditions, applies effects, and re-scans. Failure triggers rollback; an incomplete rollback is not accepted as valid evidence. A named human decision can be attached separately through Oracle.

The receipt is content-addressed; tree manifests and effect roots are recomputed; the ledger proof binds effect nodes, a transaction node and a decision node. The standalone verifier and the browser Lens check different parts; neither alone is the whole proof.

### The finality ladder

| Rung | Meaning | What it buys | State |
|---|---|---|---|
| **F0** | Telemetry / log | A claim that something happened | Older QAT tools |
| **F1** | Signed record | Tamper-evident single assertion | Shipped in Sijill |
| **F2** | Recomputable effect proof | Proof, roots, diff, policy and commit state recompute offline | In tree and live in the Lens |
| **F3** | Anchored / witnessed proof | No single log can silently rewrite or split history | Planned: RFC 3161, SCITT/COSE, witness cosignatures |
| **F4** | Final decision | A named authority is bound to one action, risk and expiry, with a remedy path | Oracle v0 local; authority network, quorum and remedy are future |

Most agent products sell F0/F1 and call it trust. F2 is the technical core. F3 makes it non-equivocal. F4 makes it useful when the answer is “no” or “a person must decide.”

---

## 4. Why the problem is hard

A receipt format is easy to prototype and hard to make real. The difficulty is why this problem deserves frontier systems, cryptography and policy engineers, not just another agent feature.

1. **Effect semantics.** What counts as an effect? File content is the easy case. Modes, xattrs, renames, processes, sockets, messages, payments, browser actions and model calls need a typed effect algebra with adapters, coverage statements and negative tests.
2. **Atomicity without a database.** A commit spans files and external services. Optimistic preconditions and rollback are not crash atomicity. A write-ahead intent journal, recovery, compensation and exactly-once boundaries are open systems work.
3. **TOCTOU and path identity.** Checking a path, then writing it, is racy. Our own red team reproduced a Windows junction-swap attack that deleted an outside file while a pinned bundle verified committed; the Windows fix holds ancestor directory handles without delete sharing. Unix needs handle-relative operations. File identity, not string paths, is the right substrate.
4. **Honest confinement.** AppContainer/Job Object, Landlock + seccomp, Firecracker/gVisor, eBPF LSM, WASM/WASI and TEEs have different guarantees. “Sandboxed” without a backend, boundary and failure mode is a slogan. Aegis reports the per-child backend and enforcement; it still trusts the recorder.
5. **Verifier parity.** Rust, JavaScript/WASM, Python and a future hardware-attested verifier must agree on canonical JSON, hash domains, integer ranges, case folding and malformed input. Our red team found a browser/Rust integer binding gap; it is fixed, but independent implementations remain the real test.
6. **Multi-agent composition.** A per-call gate cannot see a pack hunt: several agents each take an allowed step and the union crosses a line. Compose makes a first aggregate report; a signed composition receipt, a causal DAG, a live pre-action gate and semantic composition are unbuilt.
7. **Human and institutional finality.** A signature proves a key signed, not that the signer was competent, independent, uncoerced or backed by a remedy. Authority receipts, quorums, conflict declarations, appeals, SLAs and insurance are institutional design.
8. **Privacy and selective disclosure.** Evidence can leak secrets and dangerous details. Redaction that survives verification, commitment-based selective openings, threshold access and jurisdiction-aware retention are unsolved product problems.
9. **Trust anchors.** A local Ed25519 proof can be rewritten by a compromised host. Timestamps, transparency logs, witnesses, key transparency, post-quantum agility and attestation are a separate months-long engineering track.
10. **Claim evidence.** A jailbreak or capability claim needs a different evidence object from an agent effect receipt: target configuration, negative controls, baseline comparison, judge provenance and replication. That is the next frontier.

These are the reasons the project is deliberately narrow about what it claims. A toy demo can show a green check; a trustworthy layer has to survive all ten.

---

## 5. The hundredfold thesis: ten shifts

“100×” here does not mean a benchmark multiple. It means changing the unit of trust in the agent economy. These are the shifts that would make the evidence layer infrastructure rather than a tool.

| From | To | What would prove it happened |
|---|---|---|
| File effects | **Typed effects** across files, processes, network, messages, payments, browser and model calls | Adapters with coverage statements; cross-adapter policy; negative tests; independent replay |
| One transaction | **Composed evidence DAG** across agents, sessions and workspaces | Signed composition receipts; lineage; aggregate budgets; pack-hunt benchmark with false blocks and true detections |
| Post-hoc report | **Live pre-action gate + post-effect proof** | A gateway/harness calls the same policy before dispatch; a blocked composition never runs; independent evidence follows |
| Local log | **Anchored, witnessed fabric** | RFC 3161 / SCITT / transparency-log inclusion; witness cosignatures; key rotation and revocation; split-view detection |
| One verifier | **Independent implementations and SDKs** | At least two independent verifiers agree on vectors and fuzz corpora; published parity report |
| Machine verdict | **Named human with authority and remedy** | Authority receipts; k-of-n quorum; conflict declarations; appeal; SLA; escrow-linked remedy; no legal claim without counsel |
| Vendor statements / screenshots | **Reproducible claim receipts** for AI red-team and safety disputes | Target/config/protocol/baseline/raw-output/judge/replication bundle; an external party reproduces a claim in a harmless fixture; standards/community review |
| Closed gateway | **Open protocol and integrations** | MCP, Claude plugin/skill, gateway hooks, CI action, package releases; third-party adoption without the author in the room |
| Developer tool | **Recourse infrastructure** | Auditors/insurers accept the evidence object as an input to underwriting or incident review — after external audit and a real pilot |
| One repository | **Ecosystem and standard-shaped profile** | Multiple implementers, public benchmark, independent review, a DISPATCH/Independent-stream submission where appropriate, and governance beyond one author |

The compounding effect is what makes the thesis large: every additional verifier, gateway, red team and claim receipt makes the evidence layer more useful to everyone else. That is a network effect built on **evidence**, not on a token or a walled garden.

---

## 6. Reference architecture of the full system

```text
                 ┌──────────────────────────────────────────────┐
                 │  RECOURSE / ECONOMY                          │
                 │  audit · insurance · escrow · SLA · appeal   │
                 └──────────────────────┬───────────────────────┘
                                        │ contracts, remedies, claims
                 ┌──────────────────────▼───────────────────────┐
                 │  CLAIM LAYER                                 │
                 │  AI red-team claim receipts · AEGIS-Bench    │
                 │  baselines · negative controls · replication │
                 └──────────────────────┬───────────────────────┘
                                        │ reproducible claims
                 ┌──────────────────────▼───────────────────────┐
                 │  FINALITY + EVIDENCE FABRIC                  │
                 │  Oracle · witness network · anchors          │
                 │  receipts · composition DAG · selective open │
                 └──────────────────────┬───────────────────────┘
                                        │ signed observations
                 ┌──────────────────────▼───────────────────────┐
                 │  EFFECT KERNEL                               │
                 │  trial · typed adapters · policy · settlement│
                 │  file effects today · network/process/etc next│
                 └──────────────────────────────────────────────┘
```

Aegis v0 implements a slice of the effect kernel (regular files), the evidence fabric (local signed proof + browser replay), a local finality prototype and a design for the claim layer. The upper layers are the frontier agenda.

---

## 7. Security and trust: what we found in our own build

We ran an internal adversarial review before publishing the preview. The findings are in [`research/08-aegis-redteam.md`](https://github.com/Yousofalali/qat/blob/main/research/08-aegis-redteam.md), the fixes and residual risks in [`research/08-aegis-redteam-remediation.md`](https://github.com/Yousofalali/qat/blob/main/research/08-aegis-redteam-remediation.md).

**Four critical Windows issues in the first build:**

1. **Commit ancestor/junction swap.** A concurrent local actor swapped `docs/` for an NTFS junction between precondition and apply; Aegis deleted a file outside the workspace while a pinned bundle verified committed.
2. **NTFS alternate data streams.** An ADS payload was copied into the trial and committed, but was invisible to tree manifests and receipts.
3. **Program-directory ACL grants.** A target binary in the workspace or home caused the confined child to read the real workspace and excluded files.
4. **`--home` inside the workspace.** A second run copied the ledger private key and prior bundles into the trial.

**What changed:**

- Windows commit holds ancestor directory handles without `FILE_SHARE_DELETE` from before preconditions through post-scan; a lock failure commits nothing. The original junction watcher now fails with `os error 32` and the victim survives.
- NTFS ADS are refused at snapshot; non-observable files fail closed.
- Target programs inside the workspace or QAT home are refused; the real workspace and effective home are hidden; path rules that would expose them are removed.
- Home/output overlap is refused; Aegis uses a fresh in-memory Sijill ledger per transaction, so prior previews/history do not leak into a new bundle.
- Verifiers require enforced confinement for a valid proof, reject incomplete rollbacks, bound glob matching and capture, cap integers at 2^53−1 and derive case semantics from the producer backend.
- Composition was added for aggregate policy over committed bundles.

**What is still open and must be stated in every launch conversation:**

- Modes/read-only attributes are not effects and are not restored; xattrs, ACLs, empty directories and renames as first-class typed effects are not covered.
- The commit ancestor lock is Windows-only; Linux/macOS commit retains the race.
- No persistent Aegis ledger, external anchor, witness, TEE attestation or independent implementation.
- The recorder/host is trusted; `enforced` is reported, not attested by hardware.
- Authorization binding is an optional preview hash commitment only: no token/passport validation, nonce, expiry, DPoP context, issuer pinning or mandatory enforcement, and not the full proposed profile ([AUTH_BINDING.md](AUTH_BINDING.md)).
- Composition is post-hoc and unsigned; the claim-receipt layer is design only.
- The draft spec and browser copy reflect pre-remediation semantics in places; a v2 pass is required before calling the wire format final.

We publish these because a proof that hides its failures is a brochure. None of these is a reason to stop; each is a concrete engineering frontier.

---

## 8. Evaluation: what would falsify the thesis

The project needs a benchmark that can make the evidence layer lose honestly. **AEGIS-Bench v0** now exists as a self-measurement harness: it records the project's test suites, offline verifier, tamper sample, composition and two published red-team regression scripts, with commands, results and host details. On 2026-12-27 at commit `4e57506` all 11 local scenarios passed. That is a baseline, **not** the comparative evaluation the thesis requires: it does not score other products, does not include independent reproduction and is not the full benchmark described here. The full **AEGIS-Bench** remains future work, with these metrics:

Alongside it, the [attack range](aegis-attack-range.html) mutates copies of signed bundles and runs the real verifier on each attack; every case was rejected and the untouched control verified. That is evidence that the verifier catches these mutations on one host — not a comparative evaluation and not a sandbox-escape claim.

- **Coverage:** which effect classes and adapters are exercised; visible coverage gaps.
- **Containment honesty:** per-child confinement backend and enforcement; failures reported, never silently upgraded.
- **Verifier agreement:** Rust vs browser/WASM vs independent implementation on valid, malformed and hostile bundles; exact check parity.
- **Tamper resistance:** forged previews, receipts, trees, policy, commit state, ledger records; detection rate and time.
- **False blocks:** legitimate work refused by policy or confinement; measured by task and environment.
- **Composition:** pack-hunt scenarios split across agents/tools; true detections, false positives, and the cost of false blocks.
- **Human finality:** time to a bound, signed decision; expiry behaviour; cases where a human should have been involved.
- **Reproduction:** an external party can reproduce a result from the public evidence and instructions.
- **Negative results:** failures published with raw data, not filtered out.

**Falsifiers for the hundredfold thesis:**

- If gateways, labs and red teams do not use the evidence object after real pilots, the wedge is wrong.
- If independent verifiers cannot reach parity, the format is not implementable.
- If false blocks or operational cost dominate legitimate work, the gate is not deployable.
- If evidence cannot be anchored cheaply enough, F2 does not become settlement-grade.
- If claim receipts cannot be made without leaking dangerous detail, the safety-claim layer needs a different disclosure design.
- If liability does not attach to a named human/operator, F4 is not recourse.

Publishing these falsifiers is how the project avoids becoming a narrative machine.

---

## 9. Adoption and economics

### Who needs this first

- **Gateways, harnesses and agent managers** that already decide before dispatch and need a portable proof after. They can keep routing and credentials; QAT supplies the evidence object and verifier.
- **Red teams and MCP/agent security researchers** who want findings to be reproducible and scoped; Probe produces a canary-effect proof, not an LLM verdict.
- **Frontier labs’ safety, control and evaluation teams** that need a measurable boundary for agent actions, composition and evaluation integrity, and a reproducible way to settle safety-claim disputes.
- **Auditors, insurers and procurement (later)** that need evidence with a named human and a remedy. No certification or insurance is claimed today.

### Distribution surfaces

- **One command:** `qat aegis demo`; **one live page:** the Proof Theatre.
- **One wrapper:** `qat proxy` / `qat proxy-http` in front of MCP servers; `qat wrap` for discovery.
- **One agent integration:** Claude Code plugin + skill; MCP-native Oracle tools.
- **One CI primitive:** signed evidence bundle and claim gate; a composite GitHub Action is in tree ([`GITHUB_ACTION.md`](GITHUB_ACTION.md)), not yet on the Marketplace.
- **One automation surface:** a thin Python client and Node client for scripts; a hermetic release-check script; framework adapters in progress.
- **One format:** open spec, conformance fixtures, error vocabularies; independent implementations welcome.
- **One standards route:** SECDISPATCH/DISPATCH or the Independent Submissions Stream for the current draft — **not** the SCITT list. The SCITT route was suggested by list feedback on 21 December 2026 and is recorded in [`docs/specs/README.md`](specs/README.md); no IETF submission is claimed.

### Business model hypothesis

Open core (QAT code, spec, tests, Lens, Probe, Oracle v0); paid tiers only where real work exists: a named **Oracle** operator network with authority/SLA, a **Witness** anchoring/retention service, enterprise support and evidence-room deployments. No token, no custody of funds, no selling of verdicts. Any insurance product would require a licensed insurer and underwriting; nothing is claimed today. Revenue hypotheses in [BUSINESS_MODEL.md](launch/BUSINESS_MODEL.md) are hypotheses, not traction.

### Aqaba

STEADYWORK is based in Aqaba, Jordan. QAT is built from Aqaba for the world, with Arabic and English documentation. The regional angle is a bilingual operator bench and data-sovereignty-aware evidence services — not a claim of government backing, free-zone status, grants or partnerships.

### Sequenced milestones

| Horizon | Milestones (targets, not claims) |
|---|---|
| **Now–one month** | Land PR #83 through the canonical repo; upload the social preview and reply to feedback; external red-team review; independent verifier prototype; AEGIS-Bench v0 with raw negative results; signed composition receipt + verifier |
| **Two–three months** | Two design-partner pilots (gateway/harness + red team or insurer-adjacent); one published conflict/negative result; pinned CI key; RFC 3161/SCITT anchor prototype; DISPATCH/Independent-stream submission if the author chooses |
| **Six–twelve months** | Independent implementations in two languages; witness prototype; typed network/payment/computer-use adapters; claim-receipt pilot with a lab or red-team collective; public benchmark v1 |
| **Two–three years** | Neutral evidence layer used by multiple labs/gateways/auditors; a finality network with authority and remedy relationships; peer-reviewed research and standard-shaped profile |

---

## 10. Why frontier labs and hard engineers should pay attention

Not because QAT claims a revolution. Because a lab that ships agents and safety claims needs the four things QAT is building toward:

1. **A measurable boundary.** Agent control is hard to evaluate if “allowed,” “observed” and “committed” are not separate facts. QAT makes them separate and recomputable.
2. **Composition and multi-agent evidence.** The Fable 5 “pack hunt” reporting and the broader multi-agent literature point at outcomes split across agents/tools. Per-call gates cannot see the union. Compose is a first concrete layer; signed composition is a near-term deliverable.
3. **A way to settle safety-claim disputes.** The Fable 5 episode left screenshots, a vendor denial and a policy response without a shared evidence protocol. Claim receipts are a design; a lab or red-team collective that helps build and attack the format would change how these disputes are handled.
4. **A public target for adversarial review.** The report, exploit scripts, remediation and residuals are open. If the evidence primitive is useful, it should survive reviewers who are paid to break it; if it is not, the failures should be cheap and public.

A frontier lab can engage without endorsing: review the model, red-team a pilot, publish a negative result, or implement a verifier. The ask is in [`docs/launch/ANTHROPIC_BRIEF.md`](launch/ANTHROPIC_BRIEF.md): technical review and a bounded pilot, not funding, a badge or a press quote.

---

## 11. Ethics and boundaries

- No jailbreak payloads, no “liberated model” framing, no bypass playbooks, no exploitation of disabled security controls.
- No fabricated audits, endorsements, customers, revenue, partnerships, benchmarks or standards status.
- No security control bypass or account impersonation; upstream writes require a Yousofalali-authenticated session.
- No claim that the preview is an audit or a production boundary.
- No claim that the optional preview authorization binding validates a WAG token or Agent Passport, enforces nonce/expiry/DPoP, or implements the full proposed binding profile.
- Publish failures, negative results and corrections; keep the claim ledger honest.

We researched Pliny the Liberator, BT6, TASS, Trendshift, Maha, SCITT and frontier receipt work because a trust layer must understand its adversaries and neighbours. We took the threat model and the evidence discipline, not the jailbreak playbook. The strongest line from that research is not a slogan from us; it is BT6’s own public doctrine: **“Prove the effect. Separate what the model said, what it attempted and what happened. Check the receiving system.”**

---

## 12. Call to action

- **Red teams:** attack the effect transaction, the verifier, the Lens and the composition report. Reproducible failures are the most valuable review.
- **Gateways and harnesses:** pilot the evidence object and tell us where your existing policy needs a different effect model.
- **Labs and safety teams:** review the claim-receipt design, run a bounded pilot, or co-author an evaluation.
- **Independent implementers:** build a verifier in another language against the vectors; parity and disagreement are both useful results.
- **Auditors, insurers, standards people:** tell us what evidence you could actually use; the standards route for the current draft is DISPATCH/SECDISPATCH or Independent Submissions, not SCITT.
- **Design partners:** bring one consequential workflow that you would not trust to a screenshot.

**Intent is a claim. Effect is evidence.**  
**Aqaba, Jordan · STEADYWORK · 27 December 2026**

---

## Appendix A — What we can prove today

- 48 Aegis tests on Windows (22 unit + 15 integration + 11 composition), including the optional preview authorization binding.
- 40 Lens checks (Node/WASM/Rust-differential plus headless Chromium); live Lens assets 200; Sijill VERIFIED + 15 checks on the sample.
- 47 Oracle checks; 36 Probe tests; 56 evidence tests; 137 CLI library tests; 5 proxy-http end-to-end tests.
- AEGIS-Bench v0: all 11 local scenarios passed on Windows at `4e57506` (self-measurement; no competitor comparison).
- Attack range: every evidence-tamper case rejected, valid control accepted, all verifier checks exercised; self-measurement on one Windows host; failed-check details and non-claims in [aegis-attack-range.html](aegis-attack-range.html).
- Thin Python client: 7 tests passed against the built CLI; release zip verified offline with `scripts/verify-release.ps1`.
- Drop-in guards: Python guard 12 tests and adapter/dispatcher 4 tests; Node client 8 tests; runnable quickstart exercised 5 transactions; framework wiring remains sample-only.
- Four reproduced critical Windows exploits fixed; original scripts rerun and blocked; residual limits published.
- Clean-tree signed evidence bundle: every required check passes and every claim verifies; ephemeral demo key, self-consistent only.
- Live public surfaces: PR #83, profile PR #3, fork Pages, fork preview release with Windows assets and SHA256SUMS.

Full evidence and limits: [AEGIS_CLAIMS.md](AEGIS_CLAIMS.md), [RELEASE_EVIDENCE.md](RELEASE_EVIDENCE.md), [COMMAND_RECONCILIATION.md](COMMAND_RECONCILIATION.md), [EMAIL_FEEDBACK.md](EMAIL_FEEDBACK.md).

## Appendix B — External sources for the Fable 5 analysis

- [SecurityWeek, “Anthropic Disputes Fable 5 AI Jailbreak”](https://www.securityweek.com/anthropic-disputes-fable-5-ai-jailbreak/) (2026-06-12).
- [Reuters](https://www.reuters.com/5f374b32b07b/technology/us-blocks-foreign-access-anthropics-most-advanced-ai-models-axios-reports-2026-06-13/) (2026-06-12).
- [Congressional Research Service IF13217](https://www.congress.gov/crs_external_products/IF/HTML/IF13217.html) (updated 2026-10-14).
- [Cloud Security Alliance, “Rating AI Jailbreaks: The Fable 5 Episode”](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-jailbreak-severity-framework-governance/) (2026-07-02).
- [Latent Space, Pliny the Liberator & John V](https://latent.space/p/jailbreaking-agi-pliny-the-liberator/) (2025-12-16); [TWiT Intelligent Machines 849](https://twit.tv/posts/transcripts/intelligent-machines-849-transcript) (2025-12-10).
- [BT6](https://bt6.gg/) public doctrine and operator pages (accessed 2026-12-27).
- [AutoRedTeamer, arXiv:2503.15754](https://arxiv.org/abs/2503.15754); [Bijection Learning, arXiv:2410.01294](https://arxiv.org/abs/2410.01294).

Internal research: [`research/01-frontier-cryptography-and-receipts.md`](https://github.com/Yousofalali/qat/blob/main/research/01-frontier-cryptography-and-receipts.md) · [`02-sandbox-replay-blackbox.md`](https://github.com/Yousofalali/qat/blob/main/research/02-sandbox-replay-blackbox.md) · [`03-verification-and-changelog-engine.md`](https://github.com/Yousofalali/qat/blob/main/research/03-verification-and-changelog-engine.md) · [`04-agent-security-and-mcp-fuzzing.md`](https://github.com/Yousofalali/qat/blob/main/research/04-agent-security-and-mcp-fuzzing.md) · [`06-strategy-and-moat.md`](https://github.com/Yousofalali/qat/blob/main/research/06-strategy-and-moat.md) · [`08-aegis-redteam.md`](https://github.com/Yousofalali/qat/blob/main/research/08-aegis-redteam.md) · [`09-time-skipping-techniques.md`](https://github.com/Yousofalali/qat/blob/main/research/09-time-skipping-techniques.md) · [`10-repo-hunt.md`](https://github.com/Yousofalali/qat/blob/main/research/10-repo-hunt.md) · [`11-pliny-liberation.md`](https://github.com/Yousofalali/qat/blob/main/research/11-pliny-liberation.md) · [`12-maha-teardown.md`](https://github.com/Yousofalali/qat/blob/main/research/12-maha-teardown.md).
