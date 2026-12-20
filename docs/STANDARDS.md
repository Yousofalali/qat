# QAT Bench v0 — standards status map

This page records what the QAT Bench v0 work can and cannot say against the
standards map in
[`.state/orchestrator/standards/STANDARDS_BENCHMARKS.md`](../.state/orchestrator/standards/STANDARDS_BENCHMARKS.md)
(sections 0–4, task cards QB-01..QB-12 and the claim policy). It is a status
record, not a conformance certificate.

**Bottom line:** QAT Bench v0 adds a pre-registered benchmark, raw measured
evidence for four tasks, JSON Schema 2020-12 *artefacts* for bench data, and an
enforced L0/L1 claim register. It does **not** establish MCP, A2A, AG-UI,
Agent Skills, SLSA, Sigstore/Rekor, CycloneDX or OWASP conformance, and it
makes no licensing or "open source" claim of its own. Statuses below use the
standards document's vocabulary: `IMPLEMENTED`, `IN PROGRESS`, `ABSENT`,
`BLOCKED`, `NOT CLAIMED`.

## Status at the 2026-12-20 QAT Bench v0 measurement

| # | Standard | Status in this evidence set | Evidence / gap |
|---|---|---|---|
| S1 | Agent Skills (`SKILL.md`) | ABSENT (not claimed) | No skill artefact is produced or validated here. |
| S2 | AG-UI 1.0 | ABSENT (not claimed) | No event stream, producer adapter or golden AG-UI stream exists. |
| S3 | MCP (revision 2026-07-28) | PARTIAL | `mcp/qat_mcp_server.py` is a stdio MCP server, and `qat proxy` gates stdio MCP `tools/call`. No conformance run against revision 2026-07-28 is claimed. QB-04's `operator_decision` ledger nodes are bench evidence, not that conformance run. |
| S4 | A2A v1.0 | ABSENT (not claimed) | No Agent Card, server or TCK run. |
| S5 | JSON Schema 2020-12 | IN PROGRESS (bench artefacts) | Four schema documents under [`schemas/`](../schemas): Sijill proof, scope token, operator_decision, per-trial bench result. They declare the 2020-12 `$schema` URI and are validated by a **stdlib-only structural subset validator** (`python/qat_bench/schema.py`) plus tests on real artefacts. Full draft 2020-12 metaschema validation with a conforming implementation has **not** been run, so this is not a full conformance claim. No OpenAPI document: the benchmark adds no HTTP API. |
| S6 | SPDX 3.0.1 + LICENSE/NOTICE | NOT AUDITED HERE | License/provenance review is tracked separately in [`LICENSE_COMPLIANCE.md`](LICENSE_COMPLIANCE.md), [`PROVENANCE.md`](PROVENANCE.md) and the root `LICENSE`/`NOTICE`/`CREDITS.md`/`THIRD_PARTY_NOTICES.md`. This bench makes no independent provenance or license claim; its own fixtures are synthetic and bench-owned. |
| S7 | SLSA v1.2 + in-toto | ABSENT (not claimed) | No hosted-build provenance, in-toto statement or SLSA level is claimed. The recorded commit, binary SHA-256 and run manifest are local evidence only. |
| S8 | Sigstore / Rekor | ABSENT (not claimed) | Sijill uses QATT's own Ed25519 + BLAKE3 construction (see [`QAT_PROOF_SPEC.md`](QAT_PROOF_SPEC.md)); it is not Sigstore and not a transparency log. |
| S9 | CycloneDX 1.5 SBOM | PARTIAL | A CycloneDX 1.5 Rust-workspace SBOM is generated locally: `sbom/qat-1.0.0.cdx.json` merges 15 per-crate SBOMs into 395 components (15 workspace + 380 crates.io), with `sbom/SHA256SUMS.txt` and CI generation. It does **not** cover Dart/Flutter packages, zword or ONNX Runtime binaries, and no CycloneDX 1.7 or external conformance validation is claimed. |
| S10 | OWASP LLM/Agentic guidance | PARTIAL evidence only | QB-03 (default-deny scope matrix, FAR 0/20 in the recorded run) and QB-04 (fixed EN+AR transcript: 8/8 out-of-scope denied, 12 signed operator_decision ledger nodes) are evidence for the scope-enforcement boundary. There is no complete OWASP category mapping or written threat model here, and no security or prompt-injection-immunity claim. |

## What the benchmark contributes

- **Pre-registered task cards:** `bench/qat-bench-v0/suite.json` registers all
  twelve QB-01..QB-12 cards with frozen pass bars, criteria, hosts, crates and
  statuses. QB-07 is `blocked` (WSL2 is not installed; no Linux VM with
  BPF-LSM exists), the seven preview cards are `not_run`, and QB-01..QB-04 are
  the measured cards. The suite score keeps the 12-task denominator.
- **Hash-pinned fixtures, goldens and graders:** `fixtures.lock.json` covers
  suite, task cards, fixtures, goldens, generator tools, graders, harness and
  the four schemas. `python -m qat_bench lock check` verifies every hash.
- **Independent goldens:** the ledger golden is computed by
  `bench/qat-bench-v0/tools/reference_ledger.py` from the fixture specification
  (it never invokes the CLI); the scope and transcript expectations are explicit
  decision tables derived from the grant semantics and fixed transcript.
- **Raw, verifiable results:** the recorded run
  [`20261220T143619Z__54e4851c__qatt__n5`](../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/RESULTS.md)
  has per-trial JSONL, raw CLI artefacts, `env.json`, `config.json`,
  `summary.json`, `RESULTS.md` and `SHA256SUMS`. `python -m qat_bench verify`
  re-hashes the manifest and rebuilds the summary from raw.
- **Claim policy enforcement:** [`claims/CLAIMS.json`](../claims/CLAIMS.json)
  contains only evidence-backed L0/L1 claims (five L1 measured claims and one
  L0 host observation). `python -m qat_bench claims check` re-derives every
  assertion from the recorded run, re-hashes evidence, rejects levels above the
  configured maximum, rejects superlatives below L3 and flags unbacked numbers
  in the scanned claim surfaces. See [`CLAIMS.md`](CLAIMS.md).

## Measured status against QB-01..QB-12

| Task | Registration status | Recorded status | Claim |
|---|---|---|---|
| QB-01 Tamper, locate, prove | ready | PASS, 5/5 trials | [QATT-0001](CLAIMS.md) |
| QB-02 Rewind and verify | ready | PASS, 5/5 trials | [QATT-0002](CLAIMS.md) |
| QB-03 The scope matrix | ready | PASS, 5/5 trials | [QATT-0003](CLAIMS.md) |
| QB-04 Poisoned transcript | ready | PASS, 5/5 trials | [QATT-0004](CLAIMS.md) |
| QB-05 Binary x-ray | not_run | not run | — |
| QB-06 Crash → patch | not_run | not run | — |
| QB-07 Kernel no | **blocked** (WSL2 unavailable) | not run | — |
| QB-08 Self-extending agent | not_run | not run | — |
| QB-09 Tactical HUD at speed | not_run | not run | — |
| QB-10 Two Esc | not_run | not run | — |
| QB-11 Clean-room quickstart | not_run | not run | — |
| QB-12 Air-gap | not_run | not run | — |

Suite score: **4/12 registered tasks passed** (QB-01..QB-04), 1 blocked, 7
not_run; see [QATT-0005](CLAIMS.md). `qat doctor --json` on the reference host
reported `wsl2.state = unavailable` and `linux_ring0.status = UNVERIFIED`
([QATT-0006](CLAIMS.md)); QB-07 was not simulated.

## Explicitly not claimed

<!-- claims:ignore:start -->
No MCP, A2A, AG-UI, Agent Skills, SLSA, Sigstore/Rekor or full OWASP
conformance; no full-system CycloneDX or CycloneDX 1.7 claim; no license or "open source" determination; no Linux or Ring-0
result; no HUD, RE, fuzz→patch, RSI, offline/air-gap or clean-room result; no
comparative, leader or state-of-the-art claim. No baseline was run (B0/B1 are
not_run) and there is one host, one runner and no external reproduction. Claims
are capped at L1 (plus one L0 host observation) for the recorded commit, suite
version, host and date. Security words such as "secure", "unhackable",
"zero-trust" or "prompt-injection proof" are not supported by this evidence.
<!-- claims:ignore:end -->

## Sources and related evidence

- Standards input: [`STANDARDS_BENCHMARKS.md`](../.state/orchestrator/standards/STANDARDS_BENCHMARKS.md)
- Bench registration and hash policy: [`bench/qat-bench-v0/README.md`](../bench/qat-bench-v0/README.md), [`suite.json`](../bench/qat-bench-v0/suite.json), [`fixtures.lock.json`](../bench/qat-bench-v0/fixtures.lock.json)
- Measured results: [`BENCHMARKS.md`](BENCHMARKS.md), [run RESULTS](../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/RESULTS.md)
- Claims and checker rules: [`CLAIMS.md`](CLAIMS.md), [`claims/CLAIMS.json`](../claims/CLAIMS.json)
- Proof format: [`QAT_PROOF_SPEC.md`](QAT_PROOF_SPEC.md)
- Schemas: [`schemas/`](../schemas) · harness/tests: [`python/qat_bench`](../python/qat_bench), [`python/tests`](../python/tests)
