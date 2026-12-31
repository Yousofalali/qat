# QAT paper — draft package

**Title:** QAT: Offline-Verifiable Receipts for Autonomous Agent Actions  
**Author:** Yousof Almalkawi, STEADYWRK (Aqaba, Jordan)  
**Draft date:** 2026-12-20 · **Version:** 0.1.0-draft  
**Status:** **Draft prepared for arXiv/Zenodo. Not submitted. Not peer reviewed. No arXiv ID or paper DOI exists.**

This folder is a self-contained paper draft for public review. This paper has not been uploaded to arXiv, Zenodo, or any other venue, and no submission identifier should be cited for the paper.

**Software DOI (not a paper DOI).** The QAT **software** release v2.4.0 is archived on Zenodo: DOI [`10.5281/zenodo.25463794`](https://doi.org/10.5281/zenodo.25463794) (concept DOI `10.5281/zenodo.25463793`). That DOI identifies the software, not this paper. Cite it for the software release; do not cite it as the paper's DOI. A paper DOI will be added only after an actual deposit.

## Files

| File | Purpose |
|---|---|
| [`qat-flight-recorder-2026.md`](qat-flight-recorder-2026.md) | Main paper draft. Eight sections plus abstract and 25 references. Approximately 3,500 words of body text before references (with one table), plus the reference list. |
| [`paper-metadata.json`](paper-metadata.json) | Machine-readable title, abstract, authors, keywords, version, and submission status. |
| [`README.md`](README.md) | This page. |

The evidence date is 20 December 2026. "L1" in the paper follows the QAT claim register: a measured, dated, raw-backed result scoped to a recorded commit, suite, host, and n; it is not an independent reproduction.

## Evidence anchors and claim checks

Every QAT-specific number in the paper is anchored in the following first-party artifacts under the QAT repository:

| Paper claim | Source artifact |
|---|---|
| QAT Bench v0: 4/12 registered tasks passed; QB-01–QB-04 each 5/5 trials; one blocked, seven not run; no baseline | `docs/CLAIMS.md` (QATT-0001–QATT-0006), `bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/RESULTS.md`, `summary.json` |
| QB-01 tamper localisation; QB-02 replay and anchors; QB-03 scope matrix; QB-04 fixed transcript | Same run directory; per-task metrics in `summary.json` and `RESULTS.md` |
| ProofBench reference baseline: 128/128 contained, 6/6 controls, 0 false positives, median 0.023 ms, p95 0.283 ms, 135 records | `bench/proofbench/RESULTS.json`, `bench/proofbench/README.md`, `bench/proofbench/receipts/proofbench-baseline.qat-proof` |
| Child probe: 11 hostile payloads sent, 0 reached child, canary unread, one benign reached child, proxy proof verified | `bench/proofbench/RESULTS.json` (`counts.child`) |
| Conformance: 36/36 cases (8 fixture, 4 required, 24 tamper) | `standards/conformance/CONFORMANCE.md`, `standards/conformance/results/conformance-report.json` |
| Wire format, canonical JSON, BLAKE3/SHA-256, Ed25519, parent DAG, key pinning | `docs/specs/draft-almalkawi-qat-sijill-00.md`, `docs/QAT_PROOF_SPEC.md` |
| Scope, T0, proxy, MCP status, Ring-0, TPM, limits | `docs/THREAT_MODEL.md`, `docs/ARCHITECTURE.md`, `docs/HARDWARE_MATRIX.md`, `docs/PRIVACY.md`, `README.md` |
| PCTC / `qat-exec` / quorum / taint / immunity / redaction / escrow | `docs/EXEC.md`, `docs/QUORUM.md`, `docs/TAINT_LATTICE.md`, `docs/IMMUNITY.md`, `docs/PRIVACY.md`, `docs/ESCROW.md` |
| T1–T5 scope propositions | Stated and argued in the paper itself |

**Do not edit these numbers without re-opening the underlying artifacts.** Two different builds are involved: QAT Bench v0 used debug binary `qat 1.0.0` at commit `54e4851c`; the ProofBench baseline used the v2.3.0 release `qat 2.3.0` / wargame `1.2.0` at commit `304a79ec`. The paper says so and does not pool their timings.

Claims intentionally **not** made in this draft: no comparison or baseline for QAT Bench; no LLM or frontier-model attack run; no claim that detection is independent of containment; no Linux/Ring-0 enforcement result; no hardware attestation; no zero-knowledge proof; no independent audit; no IETF/OWASP/SCITT/VAA endorsement or conformance; no "first", "secure", "#1", or "production-ready" claim.

## Suggested review focus

Reviewers are asked to attack the claim scope, not just the prose:

- Is each measurement tied to the correct binary, run, host, and denominator?
- Does any sentence imply kernel enforcement, hardware attestation, completeness, or model containment beyond the evidence?
- Are T1–T5 stated strongly enough to be falsifiable while not overclaiming a formal proof?
- Is the relationship to the SCITT AI Agent Execution Profile, VAA, existing agent-action receipt drafts, in-toto/SLSA, SD-JWT/BBS, RATS/TPM, and AI control accurate?
- Do the redaction, PCTC, quorum, escrow, taint, and immunity descriptions match their documented implementation status?

Comments go to the [issue tracker](https://github.com/Yousofalali/qat/issues). This draft is offered for public review; submission does not imply endorsement, and a valid receipt is not a safety certificate.
