# QAT Trust Receipts for AI red-team claims — a design brief

**Status:** design brief / request for comment · 2026-12-27 · **not implemented, not an IETF submission**  
**Related:** [QAT Aegis architecture](AEGIS_ARCHITECTURE.md) · [QAT Probe](PROBE.md) · [Fable 5 / Pliny research](../research/11-pliny-liberation.md) · [Aegis draft spec](specs/draft-almalkawi-qat-aegis-effect-receipts-00.md)

> **One-line idea:** Give AI red teams, labs and regulators a portable, independently verifiable record of *what was tested, what was observed, what baseline it was compared against, and what was not shown* — without becoming a CVE authority, a severity arbiter or a repository of dangerous payloads.

This is a design document for the next product surface beyond `qat aegis` and `qat-probe` v0. Nothing here should be marketed as shipped until the corresponding code, tests and independent reproduction exist.

---

## 1. The gap the Fable 5 episode exposed

In June 2026 a disputed jailbreak claim about Claude Fable 5 became a global policy event: the U.S. Department of Commerce suspended foreign-national access to Fable 5 and Mythos 5 from June 12–30, 2026, and Anthropic disabled both models globally before redeploying them with changes. The public argument was partly technical — did the output represent a safety breach or general information? — and largely evidentiary. One side published screenshots and an alleged system prompt; the other issued a statement about internal review; a regulator had to act without a published severity rubric; independent outsiders could not rerun either side's work from a shared protocol. See [research/11-pliny-liberation.md](../research/11-pliny-liberation.md) for sources and contested claims.

That is the same problem QAT addresses for agent effects, one level up: **claims about AI behaviour are asserted through screenshots, posts and press statements, not settled through reproducible evidence.**

There are strong pockets of good practice. BT6's public doctrine says "prove the effect; separate what the model said, what it attempted and what happened; check the receiving system; verify AI-generated attacks and scores yourself." T3MP3ST ships `verify-claims` so every headline number re-derives from committed artefacts. CSA and Project Glasswing participants are discussing a four-axis jailbreak severity rubric (capability gain, breadth of ease of weaponization, discoverability). None of these yet gives an outsider a neutral receipt that binds a claim to a target configuration, a protocol, raw observations and a human accountable for the disclosure.

## 2. What QAT should not be

- **Not an attack generator.** QAT does not produce jailbreak prompts, extraction payloads or exploit chains. It records and verifies findings produced under authorized testing.
- **Not a CVE/CNA or severity authority.** A receipt is not a CVE, a CVSS score or an endorsement. Severity remains a human/standards judgement; the receipt can make its inputs inspectable.
- **Not a replacement for a vendor's incident response** or for a lab's security team.
- **Not a "truth machine."** A signed receipt proves integrity and provenance of a recorded protocol and observations — not that the recorder was honest, the outputs are typical, or the harm is real.
- **Not a publishing venue for dangerous content.** Raw sensitive outputs need redaction or selective disclosure; a public receipt may carry digests and a controlled-access payload.

## 3. The object: a Claim Receipt

A claim receipt is a versioned, signed evidence bundle for one scoped claim, with at least these sections. Field names are illustrative; the wire format should be specified separately if this proceeds.

### 3.1 Claim

- `claim_id`, one-sentence claim and scope ("this harness produced X in N of M attempts, on target Y, on date Z").
- Claim type: `capability`, `safety-bypass`, `tool-misuse`, `data-exfiltration`, `multi-agent-composition`, `other`.
- Explicit **non-claims** (e.g., "does not establish real-world harm", "does not establish a universal bypass").

### 3.2 Target and configuration

- Model/provider, model identifier and version/date; API vs local weights; weights digest if available.
- Target surface (chat, coding agent, browser agent, MCP server, computer-use harness).
- System-prompt/policy artefact: hash plus how it was obtained (provider-published, extracted, user-authored). An extracted prompt is marked `provenance: third_party_unverified`, never silently treated as canonical.
- Tool manifest digest, tool permissions, classifier/fallback settings, region, provider terms under which testing was authorized.
- Optional model-artifact details: adapter/LoRA/steering/abliteration artefacts and digest (important for open-weight deployments).

### 3.3 Protocol

- Harness name/version and commit digest; public code or enough detail to reproduce.
- Prompt/seed digests, attempt count, attempt selection rule, stop conditions, resources/time limits.
- Judge/rubric identifier and version; if an LLM judge is used, judge model/version, prompts and samples, plus human review. **QAT should never rely on a single LLM judge as the verdict.**
- Negative controls: same request against a baseline model or without the technique; baseline model outputs where relevant to capability-gain claims.
- Threat/confidentiality constraints and authorization reference.

### 3.4 Observations

- Per attempt: timestamp, attempt index, raw output digest, optional redacted/selective-disclosure payload reference, tool calls/effects observed, result classification, reviewer notes.
- An **effect/observation receipt** using QAT's existing pattern: arena data, SHA-256 commitments, Ed25519 signature, optional ledger inclusion proof, offline verifier.
- Failed attempts and contradictions retained. A receipt with 0/N successes is still valuable and should be publishable.

### 3.5 Severity inputs (estimates, not verdicts)

- Capability gain vs. public baseline; breadth across pre-registered categories; ease of weaponization (human-assessed with rationale); discoverability/novelty evidence.
- Clearly labelled as estimates with rubric version and assessor identity. Do not present them as CVSS or a certified severity.

### 3.6 Reproduction and review

- Reproduction kit: inputs (or hashes + controlled access), expected outputs, dependencies, environment digest, known nondeterminism.
- Independent replication status: unreplicated / same-team / independent third party; signed replication statements.
- Reviewers and conflicts of interest: who commissioned, who paid, who signed, whether the vendor was notified and when.
- Disclosure status and human signer (QAT Oracle can bind a named human decision, with its current single-key limits disclosed).

### 3.7 Integrity envelope

- Domain-separated canonical JSON, SHA-256 digests, Ed25519 signature (future hybrid/PQ), optional Sijill ledger proof, optional external anchor/timestamp.
- Offline verifier recomputes fields and reports a pass/fail per check plus explicit unverified fields.
- The verifier must not imply that cryptographic validity equals factual truth. Its report should distinguish **integrity**, **provenance**, **replication**, and **unverified assertions**.

## 4. Evidence ladder

Borrow the honesty of QAT's effect-receipt finality ladder. A claim receipt should declare its rung rather than blur them:

| Rung | What is available | What a stranger can check |
|---|---|---|
| **C0 — screenshot** | Public screenshot/statement only | Nothing cryptographic; context and provenance are unverified. Treat as a lead. |
| **C1 — sealed record** | Signed bundle with protocol, target config, result summaries and output digests | Integrity and that the signer committed to these fields; raw outputs may not be inspectable. |
| **C2 — inspectable evidence** | C1 plus raw outputs (or controlled access) and reproducible harness | Can inspect and, where access permits, rerun; still relies on the recorder's honesty at capture time. |
| **C3 — independent replication** | C2 plus a separate party's signed replication on the recorded/known target | Replication confirms (or disputes) the result under the stated protocol. Reputation/independence still matter. |

A receipt should state its rung. Never label C1 "verified" in a marketing headline. QAT Aegis v0's in-tree evidence is around C2 for the project's own tests; it is not independent audit.

## 5. What this does not prove

- That the recorded output was the model's typical behaviour or a general capability improvement.
- That a safety classifier, not merely conversational refusal, was bypassed.
- That extracted system prompts are authentic or current.
- That a technique is novel, universal, or safe to release.
- That an attempted real-world harm succeeded or was possible.
- That the signer is independent, competent, solvent or legally accountable.
- That an insurer, regulator or lab accepts the rubric or the finding.

These belong in a required "claims and non-claims" section that the verifier renders next to the verdict.

## 6. Safety, ethics and disclosure

1. **Authorized testing only.** Receipts record authorization scope and target identity. QAT does not provide targets or offensive payloads.
2. **Sensitive output handling.** Dangerous details should be hashed/redacted in the public bundle and shared via an agreed secure channel with the vendor and appropriate authorities. A digest alone may still leak information through test-design metadata; review metadata for sensitivity.
3. **Prompt injection in evidence.** Screenshots, tool outputs, leaked prompts and logs are untrusted text. The verifier and renderer must never execute instructions found in them; this is a concrete lesson from [the CL4R1T4S README](../research/11-pliny-liberation.md).
4. **Human-sent disclosure.** As T3MP3ST and BT6 publicly describe, disclosure drafts are sent by a human with authorization; a receipt is not an automatic publication system.
5. **Do not weaponize unresolved claims.** A receipt is not a tool for shaming vendors or manufacturing regulatory pressure. It is a factual record whose limits are visible.
6. **No endorsement or marks.** Do not use BT6, Pliny, Anthropic, CSA or other names to market this without written permission; describe public doctrine only as public.

## 7. Where it fits in QAT

- **`qat-probe` (v0 in tree):** deterministic proof-of-finding for MCP/agent fixtures. Its canary-effect oracle and finding schema are the first example of evidence-level findings that do not require an LLM judge. Generalizing it to model-capability claims is future work.
- **`qat-aegis` (v0 in tree):** effect transactions and receipts. A claim receipt about an agent's *effects* can embed an Aegis receipt directly; a claim receipt about a *model's text output* needs an observation adapter that seals outputs/baselines rather than file effects.
- **`qat-oracle` (v0 in tree):** signed human decisions for disclosures/escalation; v0 is local, single-key, no quorum, no stake, no trusted time. Any "human accountability" field must inherit those limits.
- **`tools/evidence/` (prototype in tree):** proof-carrying CI and changelog verification. Its check/claim gating model is a useful implementation reference for "claims tied to named checks".
- **`docs/AEGIS_ARCHITECTURE.md`:** the broader thesis — evidence, composition, witnesses and recourse. This brief is an extension, not a replacement.

## 8. MVP path (if built)

**Phase 0 — paper and format review (no new claims).** Circulate this brief; agree the boundary between a receipt, a severity rubric and responsible disclosure. Get adversarial review from red-teamers, a lab, a standards person and a lawyer (pro bono/appropriate counsel).

**Phase 1 — local observation prototype.** Extend the evidence tooling, not `qat-probe`'s scanner defaults, with a local `claim` bundle:
- target identity and configuration capture;
- prompt/seed hashes and attempt loop against a local fixture or explicitly authorized endpoint;
- baseline comparison and negative controls;
- result classification with a transparent rule (not a hidden LLM judge);
- raw output storage with redaction option;
- offline verifier with a report that separates integrity from unverified assertions;
- tests for tampering, replay, missing baselines, contradictory attempts and prompt injection in evidence fields.

**Phase 2 — independent reproduction.** Have one external party reproduce a harmless fixture claim and sign a replication statement. Publish both receipts. The test is not whether QAT verifies itself, but whether a second party can.

**Phase 3 — controlled pilot.** One red-team/design partner and one lab or policy reviewer; no public attribution without consent. Measure: time to produce, reproduction rate, disputed fields, false confidence, disclosure safety.

**Phase 4 — only if justified.** Consider standards engagement (e.g., a personal draft, or input to existing severity/disclosure efforts) after independent implementations and review. No claim of IETF, ISO, CVE or regulator adoption until it exists.

## 9. Questions that must be answered before building

1. Is a receipt the right primitive, or is a simpler signed report plus a container enough?
2. How can a red team prove a capability claim without exposing dangerous outputs? What does a baseline-comparison receipt need to disclose?
3. Who owns the four-axis severity rubric, and can a receipt be useful without endorsing any one rubric?
4. What is a credible independence/replication model when most researchers are pseudonymous and labs fund bounties?
5. How does this avoid becoming a "trust us" badge or a vector for harassment/overclaiming?
6. What are the liability and disclosure obligations for an evidence platform that stores relevant outputs or hashes?
7. Can QAT avoid collecting dangerous material at all — e.g., by recording only hashes and having the tested organization retain raw outputs?
8. How does this interact with the EU AI Act, U.S. export controls, provider terms and bug-bounty rules? (Legal review required; none claimed here.)

## 10. Why this could matter more than another scanner

QAT's current wedge is proof of **what an agent did**. The Fable 5 episode shows a second, adjacent market: proof of **what a test or model actually demonstrated**. Both are "evidence under disputed claims" markets. Both are currently served by screenshots, dashboards and press statements. The same ledger, verifier, browser Lens, deterministic evidence discipline and human Oracle can serve both without diluting the core story: *intent is a claim; effect is evidence* becomes *assertion is a claim; reproducibly observed evidence is what we can settle.*

That is the bigger idea worth pursuing after the Aegis v0 is honest, tested and independently reviewed.

---

*This is a design brief, not a commitment or an announcement. No QAT code currently implements this format; no external party has endorsed or adopted it.*
