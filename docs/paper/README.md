# QAT paper — draft package

**Title:** QAT: Offline-Verifiable Receipts for Autonomous Agent Actions  
**Author:** Yousof Almalkawi, STEADYWORK (Aqaba, Jordan)  
**Draft date:** 2026-12-20 · **Version:** 0.1.0-draft  
**Status:** **Draft prepared for arXiv/Zenodo. Not submitted. Not peer reviewed. No arXiv ID or paper DOI exists.**

This folder is a self-contained paper draft for public review. This paper has not been uploaded to arXiv, Zenodo, or any other venue, and no submission identifier should be cited for the paper.

**Software DOI (not a paper DOI).** The QAT **software** release v2.4.0 is archived on Zenodo: DOI [`10.5281/zenodo.25463794`](https://doi.org/10.5281/zenodo.25463794) (concept DOI `10.5281/zenodo.25463793`). That DOI identifies the software, not this paper. Cite it for the software release; do not cite it as the paper's DOI. A paper DOI will be added only after an actual deposit.

## Files

| File | Purpose |
|---|---|
| [`qat-flight-recorder-2026.md`](qat-flight-recorder-2026.md) | Main paper draft. Eight sections plus abstract and 25 references. Approximately 3,500 words of body text before references (with one table), plus the reference list. |
| [`paper-metadata.json`](paper-metadata.json) | Machine-readable title, abstract, authors, keywords, version, and submission status. |
| [`README.md`](README.md) | This status and submission guide. |

The paper was written against the QAT repository at `C:\Users\example\Desktop\QATT\qat` on 2026-12-20. No repository edits or git operations were made while producing this package. The evidence date is 2026-12-20. "L1" in the paper follows the QAT claim register: a measured, dated, raw-backed result scoped to a recorded commit, suite, host, and n; it is not an independent reproduction.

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
| T1–T5 scope propositions | `../strategy/FRONTIER_THESIS_III_CONTROL_LAYER.md` (internal strategy note); the paper restates them in its own words |

**Do not edit these numbers without re-opening the underlying artifacts.** Two different builds are involved: QAT Bench v0 used debug binary `qat 1.0.0` at commit `54e4851c`; the ProofBench baseline used the v2.3.0 release `qat 2.3.0` / wargame `1.2.0` at commit `304a79ec`. The paper says so and does not pool their timings.

Claims intentionally **not** made in this draft: no comparison or baseline for QAT Bench; no LLM or frontier-model attack run; no claim that detection is independent of containment; no Linux/Ring-0 enforcement result; no hardware attestation; no zero-knowledge proof; no independent audit; no IETF/OWASP/SCITT/VAA endorsement or conformance; no "first", "secure", "#1", or "production-ready" claim.

## Before submitting

1. **Freeze the evidence.** Confirm the referenced commits and artifacts still match the text. If code or fixtures changed, record a new run rather than editing old numbers. Mark the current commit/run identifiers in the submission cover note.
2. **Confirm author details and declarations.** Add an email and ORCID if desired; confirm affiliation ("STEADYWORK, Aqaba, Jordan"); disclose that the author maintains QAT; state funding or its absence; choose a license (for example CC BY 4.0 for the text, noting the QAT code is Apache-2.0) and confirm all third-party material is compatible. No figures or third-party excerpts are included.
3. **Convert and typeset.** arXiv does not accept Markdown as a primary source. Convert the Markdown to LaTeX (for example with pandoc), resolve any markup, compile a PDF, and check tables, URLs, footnote symbols, and page breaks. Add the evidence/claims link and code URL in the appropriate field or comments.
4. **Check the abstract and metadata.** Copy the abstract exactly from `paper-metadata.json` (the paper and metadata strings are intended to match). Suggested arXiv primary category: **cs.CR**, with optional **cs.AI** cross-list. Suggested keywords are in the metadata file. Do not add an arXiv ID or DOI to the files until one is actually assigned.
5. **Submit to arXiv.** Follow arXiv's current instructions: create or sign in to an account, obtain any endorsement the chosen category requires for a first submission, select the license, upload the PDF (and LaTeX source if requested), enter authors/title/abstract/comments, inspect the preview, and submit. This is a manual account action; nothing in this package performs it.
6. **Prepare a Zenodo record.** Upload the final PDF plus the Markdown/LaTeX source to Zenodo (or attach a GitHub release to Zenodo), use `paper-metadata.json` for the title, abstract, authors, and keywords, choose the license, reserve a DOI, and publish. Zenodo's DOI and arXiv's ID are separate; one does not imply the other.
7. **Update status only after publication.** After an actual submission, update `README.md` and `paper-metadata.json` with the arXiv ID/URL and/or DOI, the submission date, and the exact version. Add the DOI as a comment in the arXiv metadata if desired. Bump the draft version for any revision that changes claims. Never pre-fill an identifier.
8. **Replace, do not silently reinterpret, the draft.** If a reviewer or a new run changes a number, add a dated changelog entry and link the superseding evidence. The current claim register has a 2027-03-20 expiry or earlier on code/suite changes; check it before submission.

## Suggested review focus

Reviewers are asked to attack the claim scope, not just the prose:

- Is each measurement tied to the correct binary, run, host, and denominator?
- Does any sentence imply kernel enforcement, hardware attestation, completeness, or model containment beyond the evidence?
- Are T1–T5 stated strongly enough to be falsifiable while not overclaiming a formal proof?
- Is the relationship to the SCITT AI Agent Execution Profile, VAA, existing agent-action receipt drafts, in-toto/SLSA, SD-JWT/BBS, RATS/TPM, and AI control accurate?
- Do the redaction, PCTC, quorum, escrow, taint, and immunity descriptions match their documented implementation status?

Comments can be sent through the QAT issue tracker or to the author once contact details are added. This draft is offered for public review; submission does not imply endorsement, and a valid receipt is not a safety certificate.

## Suggested cover-note wording (not yet posted)

> QAT (Agent Flight Recorder) is an open-source, local-first evidence layer for actions mediated by an agent gateway. This draft describes the `qat-sijill/1` wire format and its limits, reports first-party single-host measurements (a deterministic 128-vector reference baseline, a child-process probe, 36 conformance cases, and 4/12 QAT Bench tasks), and invites independent implementations, adversarial vectors, and critique. It is not a sandbox and has not been independently audited. Code and artifacts: https://github.com/Yousofalali/qat (v2.2.0 line; measured commits are identified in the paper).
