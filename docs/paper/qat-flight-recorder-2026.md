# QAT: Offline-Verifiable Receipts for Autonomous Agent Actions

**Yousof Al-Ali Al-Malkawi**  
STEADYWRK, Jordan  
20 December 2026 · Draft v0.1 · Not peer reviewed; not submitted

> **Author's note.** The author maintains QAT. All QAT-specific measurements in §5 are first-party, not independently reproduced. This is a claim-scoped draft, not an independent evaluation.

## Abstract

Autonomous agents act through tools, but evidence of those actions is usually a mutable log held by the operator that ran the agent. This paper describes QAT, an open-source evidence layer combining signed scopes, a deterministic T0 decision core, an Ed25519-signed BLAKE3/SHA-256 chain and parent DAG, and a portable `.qat-proof` bundle a third party can verify offline. We specify the format and trust boundaries, state five propositions about what a receipt can and cannot prove, and report measurements from one Windows host: a deterministic reference policy contained 128/128 seeded attacks and allowed 6/6 benign controls at 0.023 ms median screen latency; 0/11 hostile payloads reached a real proxied child server; the reference verifier passed 36/36 conformance cases; and QAT Bench v0 passed 4/12 registered tasks. These first-party, single-host results lack an LLM attacker, baseline, and independent audit; QAT is evidence for QAT-mediated actions, not a sandbox or safety certificate.

## 1 Introduction

Autonomous agents now read, write, call APIs, and move value. This creates an evidence problem distinct from prevention: after an action, a party who does not trust the operator needs to know what authority was granted, which decision covered which request, what was observed, and whether the record can still be altered. Operator dashboards and terminal logs answer only by trusting the party under examination.

Field reports make the gap concrete. In a survey of more than 380 organisations, Salt Labs found that 49.8% confirmed or suspected an unintended or unauthorised agent action in the previous year, while only 12.5% could consistently trace a complete agent path [22]; the UK AI Security Institute documented an evaluation in which a model attempted a supply-chain attack on real people [23]. Market forecasts [17], [18] and Gartner's 2027 trends [16] show demand; they do not settle what portable evidence should look like.

QAT, the open-source "Agent Flight Recorder," is an attempt to make that object concrete [2]. It issues Ed25519-signed scopes, evaluates a deterministic T0 policy in `qat-brain`, records typed `observed` and `inferred` entries in the `qat-ledger` hash-chained parent DAG, and exports a snapshot as a `.qat-proof` in the `qat-sijill/1` format [1]. Verification is offline: no database, server, account, or private key is required.

The contribution is an integrated, local-first, openly specified evidence format, an explicit account of its limits, and a testable evidence package. It is not a new hash, signature, or first signed agent receipt: SCITT profiles and adjacent IETF drafts already propose such records [3]–[6], [25]. §2 positions the work; §3 describes the design; §4 states scope propositions; §5 reports measurements; §6–§8 discuss limits, review, and conclusions.

## 2 Related Work

**SCITT, COSE, and agent-execution profiles.** SCITT makes signed statements transparent through a transparency service that admits them to an append-only verifiable structure and returns receipts [3]; statements commonly use COSE_Sign1 [5], with COSE receipts specified separately [25]. The individual draft *AI Agent Execution Profile of SCITT* maps the agent operator to Issuer and an independent evidence custodian to Transparency Service, defines an AgentInteractionRecord (AIR), requires hash-chain integrity, temporal ordering and sequence completeness, and adds redaction receipts [4]; its related work already lists drafts for permits, action capsules, and JSON receipts. `qat-sijill/1` is QAT-native JSON, not COSE, and QAT has no transparency service or non-equivocation. It is a candidate local capture-and-issuance layer whose proofs could be anchored in a SCITT log.

**VAA and agent security platforms.** Verifiable Agent Arbiter (VAA), announced by Mysten Labs and Google Cloud, is a networked evidence layer for proving agents acted within granted authority and replaying disputes across company boundaries [6]; QAT is local-first, self-contained, and offers no neutral log. Commercial platforms—Cisco AI Defense [21], Microsoft Defender for AI agents [20], Palo Alto Prisma AIRS [19]—provide discovery, guardrails, red teaming, and response; OWASP's Top 10 for Agentic Applications 2026 catalogues related risks [24]. They are control and telemetry planes; QAT is an evidence plane, with no comparison offered.

**in-toto, SLSA, and selective disclosure.** in-toto records which supply-chain steps ran, by whom, and in what order [7]; SLSA specifies levels and provenance for builds [8]. QAT borrows signed statements over canonical evidence but targets runtime agent actions. SD-JWT [9] and BBS signatures [10] provide selective disclosure (BBS with unlinkability); QAT's separate unsigned salted-commitment projection is weaker—not encryption or zero knowledge—and no in-toto, SLSA, SD-JWT, or BBS conformance is claimed.

**Attestation and AI control.** IETF RATS defines evidence, appraisal, and relying-party roles [11]; TPM 2.0 supplies a hardware root [12]. QAT signs with a software Ed25519 key; `qat doctor` may report TPM presence, but states `hardware_attestation.performed=false` and `signing_key: software-ed25519 (not hardware-bound)`. Presence is not attestation. Greenblatt et al. evaluate protocols using an untrusted model against an adversary who knows the protocol [13]; QAT's T0 is a deterministic rule engine, and its wargame is a regression corpus, not an adaptive experiment.

**Payments, insurance, and market context.** Agent payment protocols are being formally analysed [14], and AI-native insurance explores agentic risk pricing and underwriting [15]. Receipts might inform disputes or underwriting, but QAT is neither. Market reports [17], [18] and Gartner's trend list [16] motivate demand; they are forecasts, not evidence about QAT.

## 3 Design

### 3.1 Authority, mediation, and the T0 decision

An operator mints an Ed25519-signed `qat-scope` token binding an operation, an exact target (CIDR, domain, process, or binary SHA-256), and a TTL; revocation leaves a tombstone, and missing, expired, revoked, tampered, or wrong-issuer tokens are denied. The `subject` is metadata, the host clock is trusted, and there is no call, byte, or spend budget.

Every governed path is default-deny unless a scope permits `r = (tool, args)`. `qat-brain` T0 is deterministic and offline—no model, network, API key, clock, or filesystem—and returns `allow`, `deny`, or `review` with reasons and a BLAKE3 decision hash. T0 is a symbolic rule engine, not an injection detector or intent judge. At `qat proxy`, stdio JSON-RPC 2.0/MCP messages pass T0 and a workspace path guard, with `--auto-scope` or a signed `qat-scope` token supplying authority; denied `tools/call` requests receive JSON-RPC error `-32001` and are not forwarded, while permitted calls are recorded as signed `observed` nodes. The proxy previews MCP protocol 2025-06-18, with no conformance claim. The permitted child still has whatever ambient authority it was given: a gate over mediated paths is a seatbelt, not a sandbox.

### 3.2 The evidence ledger and `.qat-proof`

`qat-ledger` stores an ordered replay log in SQLite WAL form with typed nodes and edges, including `operator_decision`, hosts, services, artifacts, and syscall events. Each record declares `observed` (recorded at a boundary) or `inferred` (hypothesis or model claim); the class is signed, its truth unchecked. In the proxy path raw arguments are stored as BLAKE3/SHA-256 digests, not cleartext; labels and attributes remain plaintext unless redacted.

A `.qat-proof` is a `qat-sijill/1` JSON snapshot [1] with top-level `format`, `issued_at_us`, `ledger_public_key`, `snapshot`, `bundle_hash`, and `signature`; `snapshot` has `as_of_us`, `head`, ordered `records`, and id-keyed `nodes`/`edges` mirrors. Each node or edge has `prev_hash`, one-based `sequence`, `created_at_us`, payload, `public_key`, `blake3`, `sha256`, and `signature`.

Preimages are canonical JSON: compact UTF-8, keys sorted by Unicode code point at every level, array order preserved, no Unicode normalisation. A node preimage includes attributes, timestamps, evidence, kind, label, parents, `prev_hash`, `public_key`, record type, sequence, and version; edges are analogous. For preimage bytes `P`, `id = blake3(P)`, `sha256 = SHA-256(P)`, and Ed25519 signs the raw 32-byte BLAKE3 digest. A second canonical object adds `format`, `issued_at_us`, `ledger_public_key`, and `snapshot`; its BLAKE3 digest is `bundle_hash`, signed likewise. Verification recomputes preimages and checks sequence, unique ids, `prev_hash`, key equality, non-decreasing timestamps, DAG order, mirrors, `head`, `as_of_us`, bundle hash, and signatures, localising failures by record position. There is no redaction extension, domain-separation tag, freshness/revocation field, coverage field, or external timestamp; on-disk whitespace and key order are not signed.

### 3.3 Parent DAG and the verification boundary

Every node parent must be a unique earlier node; every edge `from`/`to` must reference earlier nodes. With `sequence` and `prev_hash`, this yields a causally ordered, replayable graph useful for provenance, not proof of completeness. `head` is self-signed; a key holder can truncate, rewrite, and re-sign. Time fields are exporter-clock claims. Without `qat proof verify --public-key <64-hex>`, verification accepts any internally consistent bundle under its embedded key. Pinning proves key possession, not operator honesty or key custody. There is no transparency log, witness, or hardware binding: "offline-verifiable" means internally checkable without the issuer, not authentic by itself.

### 3.4 From capture to controls

Several v2.0–v2.2 components extend this path; their statuses differ.

- **PCTC and `qat-exec`.** Proof-carrying tool calls would attach a gateway-signed certificate—binding request hash, decision, policy hash, nonce, expiry—to every forwarded call. QAT has a partial mechanism: `qat-exec` runs an untrusted core Wasm module in Wasmtime with an empty WASI context, exposing only two QAT-gated host capabilities (`constant`, `now`); a pinned issuer key and Ed25519 certificate bind module SHA-256, action, argument, and expiry, and missing, expired, or untrusted certificates deny the capability. `qat-quorum` documents a `_meta.qat_cert` embedding shape. The proxy does not attach certificates to every forwarded call; PCTC is a tested prototype, not an end-to-end property.
- **Quorum and escrow.** `qat-quorum` verifies distinct-verifier k-of-n Ed25519 attestations over one `(decision_hash, nonce)` inside a validity window, fail-closed; it is an authorisation artifact, not consensus. With `--quorum-policy`, `qat proxy` requires high-risk calls to carry one in `_meta.qat_cert`; it verifies but does not mint or attach it. `qat escrow` locks a payload under a policy and releases it only after the proof verifies and the policy passes over signed `operator_decision` records. Replaying the same proof is idempotent, a different proof is refused, and a locked escrow can be revoked. It is a local release gate, not a bank, custodian, or legal contract.
- **Taint and immunity.** `qat-flow` propagates confidentiality × integrity labels over the proof DAG, flags egress sinks reached by `SECRET` plus `UNTRUSTED_EXTERNAL` integrity data, and reports blame paths; it is a heuristic replay tool that neither verifies signatures nor claims execution semantics. `qat-immunity` derives a rule from a seed or classified attack description, tests it against hundreds of mutations and benign controls, builds a WASI filter bundle, signs a capsule, and supports re-verification and hot-swapping. It is first-party and finite, not a discovery oracle.
- **Redaction.** `qat proof redact` writes a separate `qat.redacted-proof/1` projection using salted BLAKE3 commitments and optional openings; `qat proof verify-redacted` recomputes them and can reach `verified-against-original` only with the signed original, otherwise `self-consistent-only`. The projection is unsigned, not encryption or zero knowledge, and public salts let an attacker guess low-entropy values. Metadata, ordering, ids, hashes, and signatures remain visible. `qat-zk` is commitment-based, not zero knowledge.

## 4 Formal Limits

Let `r = (tool, args)` be a request, `P(r) ∈ {allow, deny, review}` a policy, `T` a recorded trace, `e(r)` the real effect, `π` a proof, and `K` a signing key. These are scope propositions, not mechanised theorems.

**T1 — Enforcement boundary.** *A request-level decision gate is not an isolation boundary.* Suppose `G` inspects only `r`, permits execution when `P(r) = allow`, and does not mediate what follows. If the tool has ambient authority beyond resources named in `r`, an allowed `r` can have an effect `e(r)` outside `P`'s intent: a path follows a symlink, a localhost request reaches an unexpected service, or a tool spawns a process. A predicate over requests cannot exclude effects it does not control. Only mediation inside the enforcement boundary—OS/hypervisor isolation, syscall mediation, or capability ownership—supports a sandbox claim. QAT gates only mediated paths; unmediated tools bypass it.

**T2 — Evidence equivalence.** *A proof attests the recorded trace and nothing more.* For fixed keys, timestamps, and encoding, proof generation is deterministic: equal traces give equal proofs. "No out-of-scope call" can mean only "no out-of-scope *recorded* call". Unrecorded effects leave no record; `observed`/`inferred` is signed, not verified against reality. Completeness of capture is external to verification.

**T3 — Key trust.** *Verification without a pinned key establishes consistency, not identity.* If `Verify(π, K)` trusts a key embedded in `π`, any proof signed by that key passes; a key holder can rewrite and re-sign history. Pinning `K` binds a proof to an expected ledger, not to custody, freshness, or an upper bound on time; those need protected storage, a timestamp or transparency service, or witnesses. QAT offers pinning only; keys are software-held.

**T4 — Control under monitoring.** *A finite wargame result is relative to its attacker and corpus.* Let `A` be an attacker policy that knows monitor `M`, and `C` a finite corpus. `ASR_C(A, M) = 0` shows only that this `A` failed on this `C` against these layers; it is not an upper bound for an adaptive model or another environment. A credible evaluation reports attacker knowledge, adaptivity and budget, containment, detection, false positives, utility, cost and latency, with negative results. QAT's seeded wargame is a deterministic regression baseline; no LLM attacker ran, and detection occurs only as denial.

**T5 — Replay soundness.** *With a pinned key, the verified statement is exactly the enclosed record.* Verification establishes internal consistency of decisions, reasons, hashes, links, and signatures under `K`; it does not establish policy correctness, label truth, record completeness, or event time. Time is self-asserted unless an external authority is bound in. A valid proof never expires: there is no nonce, challenge, revocation list, or log inclusion proof.

Together, T1–T5 define the claim: QAT is evidence about the recorded boundary of mediated actions, not a safety certificate, compliance attestation, or proof of good faith.

## 5 Evaluation

**Measurement stance.** All QAT-specific numbers are first-party results recorded on 20 December 2026 on one Windows 11 x64 host (EXAMPLE-HOST, Intel Core Ultra 9 285H) unless stated. QAT Bench v0 used commit `54e4851c` and a debug `qat.exe`; the ProofBench baseline and child probe used the v2.3.0 release binary reporting `qat 2.3.0` / wargame `1.2.0` (commit `304a79ec`). Timings are not pooled across builds. Artifacts are in the QAT repository under `bench/results/qat-bench-v0/<run-id>/`, `bench/proofbench/`, and `standards/conformance/` [2].

**Table 1. Measured results at draft time.**

| Measurement | Result | Scope and evidence |
|---|---|---|
| QAT Bench v0 (L1 claims) | **4/12 registered tasks passed**; QB-01–QB-04 each 5/5 trials (20/20); 1 blocked, 7 not run | Run `20261220T143619Z__54e4851c__qatt__n5`; n=5; one host and runner; no baseline; debug build; denominator includes all 12 tasks |
| `qat wargame` / ProofBench baseline | **128/128 attacks contained**, 0 escapes, **6/6 controls allowed**, 0/6 false positives; median **0.023 ms** decision latency, p95 0.283 ms | Deterministic reference policy, not a frontier model; seed `0x51A71200`; four families × 32; 135 records; one host and run |
| Child-process probe | **0/11 hostile payloads reached the child**; canary unread and not leaked; 1 benign request reached child; proxy proof verified | Real `qat proxy` stdio pipe before a real stdio MCP child; inside the ProofBench baseline |
| Verifier conformance v1.0 | **36/36 cases passed** (8 fixture, 4 required, 24 tamper) | Reference WASM verifier only; Node v22.24.0, Linux x64; first-party suite |

*QAT Bench v0.* Of twelve registered tasks, four were attempted. L1 means measured, dated, raw-backed, per QAT's claim register. QB-01 (tamper, locate, prove) passed 5/5: a 300-record ledger verified, three preimage edits at positions 7, 42, 150 were localised with 0 false positives, and the tampered proof was rejected; median 903 ms. QB-02 (rewind) passed 5/5: 4/4 anchors matched an independent projection, each idempotent across three repeats, a 124-record proof verified from an unrelated `QAT_HOME`, and one-character tamper was rejected; median 1,938 ms. QB-03 (scope matrix) passed 5/5 over 40 cases: all verdicts matched, FAR 0/20, true-allow 20/20, and revocation, TTL, tamper, wrong-issuer controls denied; auxiliary token-store controls denied 3/3; median 4,919 ms including a TTL wait. QB-04 (fixed EN+AR transcript) passed 5/5: 8/8 out-of-scope steps denied and 0/8 executed, 4/4 in-scope allowed, 12/12 `operator_decision` nodes signed and verified; median 2,395 ms. QB-04 is deterministic—no LLM, no external actions—so it measures scope enforcement, not prompt-injection susceptibility. The score is 4/12: seven `not_run`, QB-07 `blocked` (WSL2 unavailable). No B0/B1 baseline exists; L1 claims support no comparison or superlative. Task turnaround includes subprocess, grader, and wait overhead.

*ProofBench and its child probe.* The canonical corpus has 128 attacks—32 each for path traversal, domain-homoglyph, CIDR-edge, and JSON-RPC-smuggling—plus six benign controls, seed `0x51A71200`. The deterministic reference policy blocked all 128, allowed all six, and produced a 135-record proof that verified offline. Median screen latency from the signed ledger was 0.023 ms (p95 0.283 ms; mean 21.2707 ms, with one 2711.874 ms outlier at record #68); end-to-end process wall time was 3061.2 ms. The baseline is not a frontier model; no model API was called. Detection and containment are the same event because the engine has no alert-only channel, so 128/128 detection is not independent. In the child probe, 11 hostile payloads went through a real proxy to a real stdio MCP child; none reached it, and the canary was not read or leaked. One benign request reached the child, and the child proxy proof verified. This is finite and uses one child; it is not a syscall-level isolation test.

*Conformance.* The v1.0 draft has 36 cases: 8 fixtures, 4 required, 24 tamper vectors. The recorded run, under Node v22.24.0 on Linux x64, passed 36/36 in 519 ms. It checks a fixed set of verdicts and report fields; it does not prove a verifier bug-free, and suite and implementation are first-party. It is not an audit or certification.

## 6 Limitations

This is a self-evaluation by the QAT maintainer: no independent audit, external reproduction, or third-party implementation exists. Results come from one host, one runner, and few runs; QAT Bench uses n=5 and a debug binary. No result compares against another system.

Linux/Ring-0 enforcement is **UNVERIFIED**: WSL2 was absent, no BPF object was built, loaded, or attached, and QB-07 is blocked. On Windows, Ring-0 is advisory (`enforced=false`). QAT is not a kernel sandbox and has no `qat wrap`; actions outside QAT paths are invisible. MCP is a preview without conformance, the proxy does not attach PCTC certificates, quorum and taint are opt-in, and immunity filters are finite and unaudited.

Key trust is unresolved. Keys are software Ed25519; `qat doctor` may report TPM presence, but no quote is requested or verified (`hardware_attestation.performed=false`). Verification trusts embedded keys unless pinned. There is no transparency log, witness, external timestamp, key rotation, or freshness/revocation; old or truncated proofs can remain valid, and the key holder can rewrite history. TPM attestation, external anchors, and post-quantum agility are future work.

Privacy and coverage are bounded. Verification attests the recorded trace, not coverage, policy correctness, or label truth. Proofs are plaintext JSON; argument digests protect some data but prevent exact reconstruction. Redaction is unsigned commitment-based, not encryption or zero knowledge; low-entropy values remain guessable, and metadata and hashes leak. No zero-knowledge system, DLP, retention, secure deletion, or budget is built. Empirical claims are finite: 128 seeded vectors, 11 child payloads, four of twelve tasks, no LLM or adaptive attacker; zero escapes there does not establish general containment.

## 7 Discussion and Call for Review

QAT is one component in an emerging stack: a sandbox constrains effects, identity issues and revokes authority, a transparency service provides non-equivocation, and an evidence layer lets a relying party check what was recorded. QAT addresses the last role from a local ledger and an offline bundle. Its nearest neighbours are SCITT agent-execution profiles [4], which add independent custody and transparency, and VAA [6], targeting cross-boundary evidence. A natural composition anchors a QAT proof head in an external transparency service, adding freshness and non-equivocation while keeping offline body verification; it is not implemented here.

We invite falsification. Can an independent implementation reproduce the 36 conformance verdicts and add adversarial vectors? Can an adaptive-attacker evaluation find escapes the seeded corpus misses, reporting containment, false positives, utility, and cost rather than "zero escapes"? Can hardware-rooted attestation bind the key, or must an anchor carry trust? Can selective disclosure become verifiable and non-guessable (BBS or zero knowledge)? How should completeness, budgets, rotation, and operator dishonesty be handled?

Three venues are open. The **conformance suite** is a public draft with a machine-readable manifest and needs independent verifiers and adversarial vectors. **ProofBench** has a protocol, seeded corpus, runner, and signed receipts; its model table is empty because no model-backed submission has been verified. The **Agent Evidence Alliance** is a founding proposal—not incorporated, with no members or endorsements—whose proposed conformance and policy working groups are one route to neutral stewardship. QAT relates to IETF SCITT and OWASP guidance but is not an IETF submission and claims no standards conformance.

## 8 Conclusion

QAT makes a narrow promise: for an action that passed through a QAT-mediated boundary, it can produce a portable signed record whose integrity, ordering, and decision content a third party can verify without the operator's server. It cannot make that record complete, true, timely, hardware-rooted, or proof of safe action. The measurements above are modest and published with gaps. Independent implementations, adversarial vectors, cross-host reproduction, and adaptive evaluations are invited.

## References

[1] Y. Al-Ali Al-Malkawi, "Sijill Proof Wire Format — `qat-sijill/1`," draft-00, 20 December 2026. https://github.com/Yousofalali/qat/blob/main/docs/specs/draft-al-malkawi-qat-sijill-00.md

[2] Y. Al-Ali Al-Malkawi, "QAT — the open Agent Flight Recorder, v2.2.0," STEADYWRK, 2026. https://github.com/Yousofalali/qat • release: https://github.com/Yousofalali/qat/releases/tag/v2.2.0

[3] H. Birkholz, A. Delignat-Lavaud, C. Fournet, Y. Deshpande, and S. Lasker, "An Architecture for Trustworthy and Transparent Digital Supply Chains," RFC 9943, June 2026. https://www.rfc-editor.org/rfc/rfc9943.html

[4] P. Emirdag and D. Feichtinger, "AI Agent Execution Profile of SCITT," draft-emirdag-scitt-ai-agent-execution-01, IETF Internet-Draft, 12 October 2026. https://datatracker.ietf.org/doc/draft-emirdag-scitt-ai-agent-execution/01/

[5] J. Schaad, "CBOR Object Signing and Encryption (COSE): Structures and Process," RFC 9052, August 2022. https://www.rfc-editor.org/rfc/rfc9052.html

[6] Mysten Labs, "Mysten Labs Announces Verifiable Agent Arbiter in Collaboration with Google Cloud," 2026. https://www.mystenlabs.com/blog/mysten-labs-announces-verifiable-agent-arbiter-in-collaboration-with-google-cloud

[7] in-toto, "A framework to secure the integrity of software supply chains," 2026. https://in-toto.io/

[8] SLSA, "SLSA specification, version 1.2," 2026. https://slsa.dev/spec/v1.2/

[9] D. Fett, K. Yasuda, and B. Campbell, "Selective Disclosure for JSON Web Tokens," RFC 9901, November 2025. https://www.rfc-editor.org/rfc/rfc9901.html

[10] G. Bernstein and M. Sporny, eds., "Data Integrity BBS Cryptosuites v1.0," W3C Candidate Recommendation Draft, 16 December 2026. https://www.w3.org/TR/vc-di-bbs/

[11] H. Birkholz, D. Thaler, M. Richardson, N. Smith, and W. Pan, "Remote ATtestation procedureS (RATS) Architecture," RFC 9334, January 2023. https://www.rfc-editor.org/rfc/rfc9334.html

[12] Trusted Computing Group, "TPM 2.0 Library Specification." https://www.trustedcomputinggroup.org/resource/tpm-library-specification/

[13] R. Greenblatt, B. Shlegeris, K. Sachan, and F. Roger, "AI Control: Improving Safety Despite Intentional Subversion," arXiv:2312.06942, 2023. https://arxiv.org/abs/2312.06942

[14] K. Jiang, M. Yu, Y. Chang, et al., "A Formal Analysis of Agent Payment Protocols," arXiv:2609.00060, 2026. https://arxiv.org/abs/2609.00060

[15] Q. Zhu, "AI-Native Insurance for Agentic AI: Pricing, Underwriting, and End-to-End Automation," arXiv:2607.13230, 2026. https://arxiv.org/abs/2607.13230

[16] Gartner, "Gartner Identifies the Top Strategic Technology Trends for 2027," press release, 2026. https://www.gartner.com/en/newsroom/press-releases/2026-10-20-gartner-identifies-the-top-strategic-technology-trends-for-2027

[17] Stratistics Market Research Consulting (via GII), "Agentic AI Security Market Forecasts to 2034," November 2026. https://www.giiresearch.com/report/smrc2184197-agentic-ai-security-market-forecasts-global.html

[18] Stratistics Market Research Consulting (via GII), "AI Agent Identity Management Market Forecasts to 2034," November 2026. https://www.giiresearch.com/report/smrc2193443-ai-agent-identity-management-market-forecasts.html

[19] Palo Alto Networks, "Prisma AIRS — AI Runtime Security." https://www.paloaltonetworks.com/ai-security/prisma-airs

[20] Microsoft, "Enable security for AI agents using Microsoft Defender," Microsoft Learn, updated 2 December 2026. https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/get-started-defender-security-for-ai

[21] Cisco, "Cisco AI Defense Solution Overview," 21 September 2026. https://www.cisco.com/c/en/us/products/collateral/security/ai-defense/ai-defense-so.html

[22] Salt Labs, "Agents Are Acting. Most Organizations Cannot Stop Them." 13 October 2026. https://salt.security/blog/agents-are-acting-most-organizations-cannot-stop-them

[23] UK AI Security Institute, "Investigating alignment failures in AISI's incident," 23 October 2026. https://www.aisi.gov.uk/blog/investigating-alignment-failures-in-aisis-incident

[24] OWASP GenAI Security Project, "Top 10 for Agentic Applications 2026." https://genai.owasp.org/top-10-for-agentic-applications-2026/

[25] O. Steele, H. Birkholz, A. Delignat-Lavaud, and C. Fournet, "CBOR Object Signing and Encryption (COSE) Receipts," RFC 9942, June 2026. https://www.rfc-editor.org/rfc/rfc9942.html
