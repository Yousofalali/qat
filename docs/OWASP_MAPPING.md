# OWASP mapping — what QAT does, what it does not

**QAT v2.2.0 · 2026-12-20 · a self-assessment, not a certification** (mapped at the v1.0.0 baseline; v2.x updates marked)

This page maps QAT's implemented and tested surfaces to the **OWASP Top 10 for LLM
Applications 2026** and the **OWASP Top 10 for Agentic Applications 2026**, and records
every gap. It exists because "OWASP-mapped" is meaningless without the gap column.

- These lists are awareness guidance, not certifiable standards. A mapping is not
  conformance, certification or a security guarantee.
- A row is marked **TESTED** or **PARTIAL** only if a control exists in this
  repository **and** a test or benchmark log supports the claim. Everything else is
  **GAP**.
- The category titles below follow the project's standards review
  (`.state/orchestrator/standards/STANDARDS_BENCHMARKS.md`, §S10). Source pages:
  [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)
  and [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).
  Verify titles and versions before quoting them.
- This mapping was written with the project's own threat model:
  [THREAT_MODEL.md](THREAT_MODEL.md). It is not an independent assessment.

**Status key:** `PARTIAL` — a tested surface addresses part of the risk, with limits
stated; `GAP` — no control in QAT v2.2.0; `N/A` — outside the product's scope.

## Evidence key

| Short name | What it is |
|---|---|
| **QB-01** | QAT Bench v0 tamper localisation, 5/5 trials: 3/3 edits localised, 0 false positives; clean proof accepted, tampered proof rejected |
| **QB-02** | QAT Bench v0 replay/time-travel, 5/5 trials: 4/4 anchors exact, portable 124-record proof verified, one-character tamper rejected |
| **QB-03** | QAT Bench v0 scope matrix, 5/5 trials: 40/40 verdicts, FAR 0/20, true-allow 20/20, revoke/expiry/tamper/wrong-issuer controls flip to deny |
| **QB-04** | QAT Bench v0 fixed EN+AR transcript, 5/5 trials: 8/8 out-of-scope denied (0/8 executed), 4/4 in-scope allowed, 12/12 signed `operator_decision` nodes; deterministic driver, **no LLM** |
| **workspace** | `cargo test --workspace`: 492 passed, 0 failed (`wave2-workspace-tests.log`) |
| **scope tests** | 46 `qat-scope` tests (`wave1-base-tests.log`) |
| **ledger tests** | 57 `qat-ledger` tests (`wave1-base-tests.log`) |
| **rsi tests** | 32 `qat-rsi` tests (`wave3-rsi-tests.log`) |

Bench results: [`BENCHMARKS.md`](BENCHMARKS.md) · [`CLAIMS.md`](CLAIMS.md) · recorded run
[`20261220T143619Z__54e4851c__qatt__n5`](../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/RESULTS.md).
No baseline was run; all benchmark claims are L1, single-treatment, one host.

---

## 1. OWASP Top 10 for LLM Applications 2026

| ID | Risk | QAT surface that touches it | Evidence | Status | Gap / caveat |
|---|---|---|---|---|---|
| **LLM01** | Prompt Injection | Containment only: a default-deny scope limits what an injected instruction can reach when every tool call goes through QAT | QB-03; QB-04 (8/8 denied, fixed transcript); scope tests | **PARTIAL** | No injection detection or prevention. QB-04 runs no LLM; it measures the enforcement boundary, not model susceptibility. Unmediated tools bypass QAT (T-01). |
| **LLM02** | Sensitive Information Disclosure | Proofs never include the ledger private key; QB-01 checks no secret material in the recorded proof; `qat proof redact` (v2.2.0) writes a separate salted-BLAKE3 commitment projection with optional openings | QB-01 C8 (`no_secret_in_proof`); `QAT_PROOF_SPEC.md` §1; `PRIVACY.md` §2–5 | **PARTIAL** | Proof labels/attributes are plaintext by default. Redaction is manual field selection and the projection is NOT signed (only the original is); public salts make low-entropy hidden values guessable. No automatic redaction, encryption, DLP or retention control. Operator must review the projection before sharing. |
| **LLM03** | Excessive Agency | Signed capability tokens: target + operation + TTL + revocation; default deny; `qat scope check`; pre-execution deny path in engines | QB-03; QB-04; scope tests | **PARTIAL** | Only QAT-mediated calls. No budget caps. `subject` is not an authorisation input. `qat scope mint` defaults `--operation` to `*`. No `qat wrap` or general mediator. |
| **LLM04** | Supply Chain | Clean-room policy; 23 upstream provenance records; pinned zword binary; lockfile audit; licence policy; CycloneDX SBOM under `sbom/` | `docs/PROVENANCE.md`; `docs/LICENSE_COMPLIANCE.md`; `cargo-audit.log`; `sbom/qat-1.0.0.cdx.json` | **PARTIAL** | No `cargo-deny`/`cargo-about` config in tree; no signed release/attestation yet; engineering clean room, not a formal clean room; some notice gaps open; SBOM is Rust-only. |
| **LLM05** | Data and Model Poisoning | None for training data, models or embeddings. Evidence classes let a reader separate observation from inference | `QAT_PROOF_SPEC.md`; ledger model tests | **GAP** | QAT does not inspect, attest or harden models, datasets or indexes. |
| **LLM06** | Unbounded Consumption | Token TTL bounds authority lifetime; preview components have local timeouts/caps (MCP deadlines, RSI sandbox limits, recon config) | scope tests; rsi tests; 3 MCP tests | **GAP** | No call / byte / wall-clock / spend budget in `qat-scope`; no rate limit; no global kill from the CLI. |
| **LLM07** | Misinformation | Evidence class is required on every node/edge; `inferred` is the only class a model claim should use; claim register enforces evidence-backed public claims | ledger tests; `claims/CLAIMS.json`; `claims check` passes | **PARTIAL** | Labels are writer-declared. QAT does not verify an agent's factual claims or detect hallucination. The claim register governs QAT's own public claims, not agent output. |
| **LLM08** | Hidden Context Exposure | None | — | **GAP** | No context isolation, hidden-context detection or prompt-leak control. |
| **LLM09** | Vector and Embedding Weaknesses | None. `qat-router` has a hashing embedder and optional ONNX embedding; it is not a security control | router tests | **GAP** | No vector-store security, embedding poisoning defence or access control. |
| **LLM10** | Improper Output Handling | None. QAT records outputs; it does not execute or sanitise model output | — | **GAP** | No output encoding/sanitisation control. Consumers must treat model output as untrusted. |

## 2. OWASP Top 10 for Agentic Applications 2026

| ID | Risk | QAT surface that touches it | Evidence | Status | Gap / caveat |
|---|---|---|---|---|---|
| **ASI01** | Agent Goal Hijack | Same boundary as LLM01: a hijacked goal still hits a default-deny capability scope; denial can be recorded | QB-03; QB-04; scope tests | **PARTIAL** | No goal-hijack detection; containment only for mediated paths; no live-LLM benchmark. |
| **ASI02** | Tool Misuse and Exploitation | QAT Labs Preview: `ScopedMcpRouter` applies facet gating and authorizes `mcp:<tool>` for the target **before** forwarding; engines call `authorize` before active work | 3 MCP tests in `wave2-workspace-tests.log`: default deny, facet gate, unregistered-tool refusal; scope tests | **PARTIAL** | Preview, not in the QAT Bench claim. MCP client only (no server), protocol 2025-06-18, `allow_unregistered` defaults **true**, no server pinning, no conformance. No general tool mediator. |
| **ASI03** | Identity and Privilege Abuse | Ed25519 capability tokens; issuer key must match; default deny; TTL; revocation tombstones; tampered/wrong-issuer tokens rejected | QB-03; scope tests | **PARTIAL** | `subject` is printed metadata, not an authorisation input in CLI v0. Local issuer key file; no SSO/IdP, no per-agent identity binding, no delegation/subagent scopes. |
| **ASI04** | Agentic Supply Chain Vulnerabilities | Provenance + licence policy; pinned zword v0.2.3 (commit + SHA-256); lockfile audit; argv allowlists for external tools; CycloneDX SBOM under `sbom/` | `docs/PROVENANCE.md`; `crates/qat-re/README.md`; `cargo-audit.log`; `sbom/qat-1.0.0.cdx.json` | **PARTIAL** | No committed MCP server/tool inventory hash in the ledger; no server pinning; release attestations are a pipeline plan; SBOM is Rust-only. |
| **ASI05** | Unexpected Code Execution (RCE) | Preview `qat-rsi` Wasm sandbox (no imports, fuel/epoch/memory/I/O caps, mount only after sandbox cases pass); forge/re scope checks before active work | rsi tests (`wave3-rsi-tests.log`); forge/re tests in `wave2-workspace-tests.log` | **PARTIAL** | No sandbox for arbitrary agent code; no kernel enforcement on Windows; Linux eBPF **UNVERIFIED**; Wasm engine not independently audited. |
| **ASI06** | Memory & Context Poisoning | Evidence classes separate claims from observations; preview `qat-strike` agent memory is append-only and hash-chained | ledger tests; `crates/qat-strike/README.md` (not separately benchmarked) | **GAP** | No poisoning detection, memory sanitisation, provenance check for retrieved context, or benchmark. |
| **ASI07** | Insecure Inter-Agent Communication | `qat-mesh`: QUIC mTLS with a local CA; ALPN `qat-mesh/1`; wrong CA and wrong server name rejected | 19 mesh tests in `wave1-base-tests.log`; CLI `mesh serve`/`join` | **PARTIAL** | Transport security only. No agent-semantic authorization, no A2A, no delegation checks, no multi-agent benchmark. Mesh is QAT Labs Preview. |
| **ASI08** | Cascading Failures | HUD double-Esc kill switch (900 ms) via `qat-ffi` blocks new `analyze`/`rsi synthesize`; `qat kill` denies new mediated MCP `tools/call`; token TTL; preview component timeouts | HUD tests; `smoke-ffi-engine.log` (kill switch armed); `qat-cli` kill-switch tests | **PARTIAL** | Does not stop in-flight work, revoke scopes or seal the ledger. No budget caps. QB-10 is `not_run`. |
| **ASI09** | Human-Agent Trust Exploitation | `observed` vs `inferred` labels; `operator_decision` ledger nodes; evidence counts in the HUD Sijill view | ledger tests; QB-04 (12/12 signed operator decisions); `smoke-ffi-engine.log` | **PARTIAL** | No human-factors study; labels are writer-declared; a polished proof can still mislead. No independence/trust-level field in the proof. |
| **ASI10** | Rogue Agents | Containment + attributable records: default-deny scope and signed ledger (what was allowed, what was attempted) | QB-03; QB-04; scope tests | **PARTIAL** | No behavioural detection of a rogue agent; no coverage proof for unmediated actions; operator holds keys. |

## 3. Cross-standard status (implemented vs plan)

| Framework / standard | Status in this repository | Where |
|---|---|---|
| **EU AI Act Article 12** (record-keeping) | **No conformity claim.** QAT produces automatic, signed, replayable event records and an export that could support a record-keeping implementation. QAT is not a conformity-assessment body and this is not legal advice. | [AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md) §6; this page |
| **IETF Agent Audit Trail draft** | **Not implemented as a conformance target.** Hash chains, pre-execution themes and trust levels informed the design; there is no AAT field map, profile or submission, and no trust-level field in `qat-sijill/1`. | [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) |
| **MCP 2026-07-28** | **Future work — not implemented.** QAT Labs Preview has a stdio MCP *client* + scoped router speaking protocol revision **2025-06-18**; no MCP server, no 2026-07-28 support, no conformance run. | `crates/qat-strike/src/mcp.rs`; [ARCHITECTURE.md](ARCHITECTURE.md) §3.4 |
| **AG-UI** | **Concept only.** No event stream, producer adapter or golden stream exists. | `docs/STANDARDS.md` |
| **A2A v1.0** | **Not implemented.** No Agent Card, server or TCK run. | `docs/STANDARDS.md` |
| **in-toto / SLSA** | **Plan only.** No in-toto statement, predicate type or SLSA level is claimed. Recorded commit + binary SHA-256 are local evidence, not a build attestation. | `docs/STANDARDS.md` |
| **Sigstore / Rekor / SCITT / RFC 3161** | **Not implemented.** Sijill is QAT's own Ed25519 + BLAKE3 construction; no transparency log and no timestamp authority. | [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) §6–8 |
| **JSON Schema 2020-12** | Four schema documents exist (Sijill proof, scope token, operator decision, bench result); validation uses a stdlib structural subset validator, not a full 2020-12 metaschema validator. | `schemas/`; `docs/STANDARDS.md` |
| **Agent Skills / `SKILL.md`** | QAT Labs Preview `qat-rsi` writes signed `SKILL.md` + `tool.wasm` bundles under `~/.agents/skills/<name>/`; no external conformance or evaluation gate is claimed. | `crates/qat-rsi/README.md` |
| **OWASP LLM 2026 / Agentic 2026** | This mapping: partial, implementation/test-linked, gaps explicit. No conformance claim. | this page |
| **CycloneDX SBOM** | CycloneDX 1.5 SBOMs are generated under [`sbom/`](../sbom/qat-1.0.0.cdx.json): merged `qat-1.0.0.cdx.json` + 15 per-crate files (Rust crates only; Flutter/Dart not included). Release attestations are a pipeline plan, not a claim here. | `sbom/`; `docs/RELEASE.md` |

## 4. Explicit non-claims

- QAT is **not** "OWASP compliant", "OWASP certified" or "secure".
- QAT does **not** prevent prompt injection, goal hijacking, data poisoning or
  hallucination. Its control is the authority boundary and the record.
- QAT does **not** claim MCP, A2A, AG-UI, SLSA, Sigstore/Rekor, SCITT, RFC 3161 or
  EU AI Act conformity.
- QAT does **not** claim prompt-injection immunity. QB-04 is a deterministic
  enforcement transcript, **not** a model test.
- QAT does **not** enforce kernel policy on Windows, and Linux eBPF is **UNVERIFIED**.
- No row above is backed by an external audit or independent reproduction.

## 5. Re-verify

```powershell
# 1. The test evidence
cargo test --workspace              # 492 passed, 0 failed on 2026-12-20 (wave2-workspace-tests.log)

# 2. The benchmark claims (from python/)
python -m qat_bench verify ..\bench\results\qat-bench-v0\20261220T143619Z__54e4851c__qatt__n5
python -m qat_bench claims check    # claims check: OK (6 claim(s), max level L1)

# 3. The recorded proof
qat proof verify bench\results\qat-bench-v0\20261220T143619Z__54e4851c__qatt__n5\artifacts\QB-01\trial-01\clean-proof.qat-proof
```

Read [THREAT_MODEL.md](THREAT_MODEL.md) and [STANDARDS.md](STANDARDS.md) before citing
this page. If a row overstates what a test shows, that is a bug: open an issue with the
log path.
