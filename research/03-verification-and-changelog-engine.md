# 03 — Verification and Changelog Engine

### A continuously proving repo for QAT — and a changelog that cannot outrun its evidence

**Research date / link access date:** 2026-12-26 (America/Chicago)  
**Branch:** `feat/aegis-omega` · **Working tree:** `<local path>`  
**Task:** `task-3` — verification and changelog acceleration research  
**Author:** `verify-scout` (research subagent)  
**Status:** research memo and architecture proposal. **No code was modified.** This is the only file written.

---

## Table of contents

0. [Executive summary — the recommendation](#0-executive-summary--the-recommendation)
1. [What "10–100x" can and cannot mean](#1-what-10100x-can-and-cannot-mean)
2. [QAT baseline: rare strengths, concrete gaps](#2-qat-baseline-rare-strengths-concrete-gaps)
3. [The 2026 tool landscape (verified 2026-12-26)](#3-the-2026-tool-landscape-verified-2026-12-26)
4. [Recommended 2026 stack: adopt, evaluate, avoid](#4-recommended-2026-stack-adopt-evaluate-avoid)
5. [Architecture: the Continuously Proving Repo](#5-architecture-the-continuously-proving-repo)
6. [Artifact schemas and commands](#6-artifact-schemas-and-commands)
7. [CI topology, gates, and policy](#7-ci-topology-gates-and-policy)
8. [Trust model: what a receipt proves and does not prove](#8-trust-model-what-a-receipt-proves-and-does-not-prove)
9. [Ten-to-hundred-x impact model](#9-ten-to-hundred-x-impact-model)
10. [Minimal implementation plan](#10-minimal-implementation-plan)
11. [Risks, anti-patterns, and overclaim traps](#11-risks-anti-patterns-and-overclaim-traps)
12. [Open decisions for the lead](#12-open-decisions-for-the-lead)
13. [Primary sources](#13-primary-sources)

**Appendix A:** Verification Receipt JSON Schema (draft)  
**Appendix B:** Changelog fragment, rendered entry, and evidence record  
**Appendix C:** Draft policy file  
**Appendix D:** QAT-specific harness and property inventory

---

## 0. Executive summary — the recommendation

**Top recommendation.** Make the *claim* the unit of CI. Every shippable claim becomes a signed, offline-re-verifiable **Verification Receipt**; every changelog bullet is rendered only from claims whose assertions re-derive from raw evidence. Build that thin evidence layer **first** — it reuses QAT's existing `qat_bench claims check`, `SHA256SUMS` discipline, Ed25519 proofs and public-tree guard — then spend engineering effort where it buys proof:

1. **Kani** on the pure trust-spine functions (`qat-scope`, `qat-brain`, `qat-ledger`, `qat-quorum`), pinned and run on Linux CI;
2. **proptest + differential conformance** across the three verifier implementations (Rust CLI, wasm, browser JS) and the proxy/brain decision paths;
3. **cargo-mutants `--in-diff`** on changed trust-spine lines;
4. **cargo-fuzz (libFuzzer) in Linux CI** on the MCP JSON-RPC, scope-target and proof-bundle parsers;
5. **TLA+/Apalache or Alloy** for the quorum/escrow protocol, plus a single **Verus** invariant module if it earns its keep;
6. **SLSA-shaped provenance + GitHub/Sigstore attestations + semver checks** on release artifacts.

**Do not** try to verify the whole 29-crate workspace with deductive tools in 2026. Do not adopt Creusot, Prusti, Flux or Lean broadly; they are real tools with real costs, and QAT has no existing Why3/Viper/Lean investment. Do not let AI review, or an AI-written proof's self-report, count as evidence. AI may *propose* harnesses, proofs, tests and changelog text; deterministic checkers and signed receipts *decide*.

### Why this is the highest-leverage move

- QAT already has the scarce cultural asset: a **claim register** with structured assertions, numeric-token scanning, a superlative-needs-L3 rule, a public correction log, reproducible evidence directories, and offline proofs. Most projects have none of this. The missing piece is connecting CI "green" and changelog prose to signed, re-derivable evidence.
- QAT's evidence is currently **hand-wired and duplicated**: `ci.yml`, `evidence.yml`, `evidence-verify.yml`, `bench-evidence.yml` re-run overlapping checks on every PR; `release.yml` attests artifacts but there is no in-toto statement or SLSA level (the repo says so itself); the changelog's "Claim rule" is policy, not a gate.
- The tools for a 10–100x improvement are **shipped and mature enough now**: Kani 0.69.0, cargo-semver-checks 0.52.0, cargo-mutants 27.1.0, cargo-fuzz 0.13.2, proptest 1.12.0, cargo-nextest 0.9.154, zizmor 1.33.1, `actions/attest@v4` custom predicates, SLSA v1.2 VSAs, Sigstore bundles. None requires a research leap.
- Platform reality dictates the split: **Kani and cargo-fuzz do not run on QAT's Windows host** (Kani ships Linux/macOS bundles; cargo-fuzz states Unix-like only). QAT already has `ubuntu-24.04` jobs, so this is configuration, not a blocker.

### The five moves, ranked by leverage per unit of effort

| # | Move | Primary 10–100x effect | Cost | Platform | Confidence |
|---|---|---|---|---|---|
| 1 | **Evidence-gated changelog + signed receipts** (`qat changelog`, `qat evidence`) | Release notes + evidence assembly from hours of manual cross-checking to minutes; unsupported numeric claims become impossible to merge | Low–medium; reuses `claims check` and existing CI | Windows + Linux | High — pieces already exist |
| 2 | **Affected-only PR lane + content-addressed receipt reuse** (nextest `rdeps`, changed-crate selection; no re-run of unchanged evidence) | Full 29-crate suite → changed crates + dependents; PR p50 target 5–20x faster, less duplicate CI | Low–medium | Windows + Linux | High for compute; validate on real PR history |
| 3 | **Kani harnesses + contracts on the trust spine** | Bounded proof for all inputs of parsers/normalizers/threshold math; catch panics/overflows/alias bugs tests miss; contracts make callers cheap | Medium–high (specs are the work) | Linux | Medium–high for the listed pure functions |
| 4 | **Differential conformance + fuzzing** (CLI vs wasm vs JS; proxy vs brain; MCP/proof parsers) | Millions of cheap cross-implementation comparisons; the bug class QAT has actually shipped (backslash, case, percent-decode, duplicate JSON keys) | Medium | Linux for fuzz; Node/Python for conformance | High — Cedar's ~100M-nightly differential gate is the precedent |
| 5 | **In-diff mutation + TLA+/Alloy protocol models + semver/supply-chain gates** | Mutation wall-clock 10–100x on typical PRs; protocol invariants made explicit; API and supply-chain regressions fail early | Medium | Linux mostly; Alloy/Apalache need Java | Medium; mutation score is a proxy, models need conformance |

### What the evidence says about the AI part

- **AI-assisted formal verification became real in 2026.** AlphaProof Code (DeepMind/Google) verified key security properties of the *compiled machine code* of libsignal: ~4.0M lines of Lean, ~15,000 lines of human-vetted Signal-specific specifications, plus a reusable ~15,000-line Arm semantics formalization ([arXiv:2612.26424](https://arxiv.org/abs/2612.26424), submitted 2026-12-16; **preprint**, code at [google-deepmind/code-verification](https://github.com/google-deepmind/code-verification)). This is strong evidence for "AI writes proofs, humans own specs, kernels check proofs" (the "first" claim is the authors'). It is **not** evidence that an agent can be trusted to state the right property.
- **Cedar is the best architectural precedent for QAT's policy engine.** Verified evaluator, authorizer and validator in Lean; verification queries proved sound/complete; Lean model ~10x smaller than the Rust production code; **~100M differential random tests nightly** between the Lean model and Rust production; **release gate: no Cedar version ships unless model, proofs and differential tests are current** ([ETAPS Industry Day 2026 slides](https://leodemoura.github.io/static/etaps-industry-2026/); [cedar-spec](https://github.com/cedar-policy/cedar-spec)).
- **AI review agents and fuzzers are complementary, not substitutes.** Project Zero compared Fuzzilli and BigSleep on V8 over six months: 45 vs 37 actionable vulnerabilities, ~25% overlap in production, ~60% in a controlled rediscovery experiment; bugs hard for a fuzzer tended to also be hard for the agent ([Project Zero, 2026-10-27](https://projectzero.google/2026/10/fuzzing-v-AI.html)).
- **Agents inside CI/CD are an attack surface.** A 2026 preprint ran 16,335 trials of indirect prompt injection against LLM-backed CI/CD agents: susceptibility ranged 0.2%–52.2% across 11 models; some models staged attacker-supplied commands for later CI steps in up to 7.6% of trials (4.6% excluding a harmless echo) ([Zenodo 23954257](https://zenodo.org/records/23954257), **preprint**). Design consequence: agent output is an input to verification, never the evidence; agents get read-only tokens, no release signing keys, and cannot approve their own spec/policy changes.

---

## 1. What "10–100x" can and cannot mean

"10–100x" is only meaningful with a denominator. Four different denominators matter here, and they do not all get the same multiplier.

| Denominator | What changes | Realistic multiplier | Why |
|---|---|---|---|
| **Engineering hours to assemble/verify a release** | Manual running of commands, copying numbers into prose, re-checking claims, chasing stale docs → signed receipts + deterministic renderer + one offline verify | **10–100x** fewer hours; near-100% of numbers re-derived | The work is mostly redundant today; `claims check` and `qat proof verify` already prove the primitives |
| **PR wall-clock / CI compute** | Full workspace + evidence workflows on every push → affected crates/tests + reusable receipts (PR only; release always fresh) | **5–20x** on typical single-crate PRs; less on workspace-wide changes | Depends on change locality and test graph; must be measured on real PR history |
| **Mutation testing wall-clock** | Whole-workspace mutants (hours) → `--in-diff` mutants on changed lines + sharding + `--iterate` | **10–100x** on typical PRs; roughly proportional to changed-lines share | cargo-mutants' own design: `--in-diff`, `--shard`, `--iterate`, baseline only targeted packages |
| **Bugs caught before release per unit of compute** | One-shot tests → Kani (all inputs in a bound) + differential fuzzing + continuous corpus | **Unquantified until measured**; can be very high on parser/normalizer surfaces, near zero on code with no oracle | Depends entirely on property quality and target; avoid promising a number |
| **Time to reproduce an incident** | Flaky CI or production transcript → deterministic replay of recorded inputs | **100–1000x** for the reproduction step (hours/days → seconds/minutes) | QAT already has seeded wargame + recorded proofs; Antithesis demonstrates nanosecond time-travel debugging |

**What does *not* get 10–100x faster**

- **Writing the specification.** Kani needs harnesses, Verus needs specs, TLA+ needs a model. The AlphaProof Code result is instructive: ~4M lines of proof rest on ~15k lines of *human-vetted* specification. Specifications are the bottleneck, and they are also the thing worth reviewing most carefully.
- **First-time deductive verification of a large crate.** Incremental adoption on small pure functions is the only credible path.
- **Security judgment and design review.** Tests and proofs answer "does it satisfy P?"; they do not answer "is P the right property?".
- **Novel, non-local bugs in code with no oracle.** Fuzzers and proofs both need an observable violation.

**Planning targets (estimates to validate, not measurements)**

| Metric | Baseline (today, approximate) | Target after rollout |
|---|---|---|
| PR gate wall-clock | Full workspace tests + overlapping evidence jobs | ≤15 min p50; affected-only fast lane |
| Release evidence assembly | Manual/hand-wired, best effort | Deterministic render; offline verify in seconds |
| Changelog bullets backed by re-derived evidence | Policy only | 100% of numeric claims; explicit `narrative`/`not claimed` otherwise |
| Trust-spine functions with a Kani/proptest property | 0 Kani; ad-hoc tests only | ≥12 named properties across scope/brain/ledger/quorum |
| Parser fuzz targets with persistent corpus | 0 cargo-fuzz targets | ≥4 targets; regression corpus replayed on every PR |
| Semver/API gate | none | cargo-semver-checks on changed crates |
| Release supply-chain | SBOM + GitHub attestations (public repo) | + custom verification-receipt attestation + VSA + offline REB |

---

## 2. QAT baseline: rare strengths, concrete gaps

### 2.1 What QAT already has (as of `feat/aegis-omega`, 2026-12-26)

| Asset | Path / workflow | Why it matters for this proposal |
|---|---|---|
| Claim register with typed assertions | [claims/CLAIMS.json](../claims/CLAIMS.json), [docs/CLAIMS.md](../docs/CLAIMS.md), [python/qat_bench/claims.py](../python/qat_bench/claims.py) | Already re-derives counts/medians from raw `trial_result` records; scans numeric tokens; superlatives require L3; only L0/L1 registered today |
| Public correction log | [claims/CHANGELOG.md](../claims/CHANGELOG.md) | "Corrections are public and dated; never silently edit a published claim" — exactly the changelog ethic to generalize |
| Recorded runs with manifests | `bench/results/qat-bench-v0/…/SHA256SUMS`, `summary.json`, raw JSONL | Re-hash + re-derive pattern already implemented |
| ProofBench receipt | `bench/proofbench/receipts/proofbench-baseline.receipt.json` | A receipt schema exists (`proofbench.receipt.v1`) with proof hash, results hash, counts, caveats |
| Sijill portable proof | [docs/QAT_PROOF_SPEC.md](../docs/QAT_PROOF_SPEC.md), `schemas/sijill-proof.schema.json` | Offline Ed25519 + BLAKE3 proof verification; the release evidence bundle can carry the same philosophy |
| Evidence workflows | `.github/workflows/evidence.yml`, `evidence-verify.yml`, `bench-evidence.yml` | Conformance vectors, wasm rebuild check, manifest pin, recorded-run re-derivation, proofbench re-measurement, dual-OS reproduce — a release-gate skeleton already |
| Public-tree guard | `.github/workflows/public-tree-guard.yml`, `scripts/check_public_tree.py` | Prevents CHANGELOG entries from being lost in private→public sync; a changelog renderer must be compatible with it |
| Release attestations | `.github/workflows/release.yml` (`actions/attest-build-provenance@v4.2.2`, `actions/attest-sbom@v4.1.0`) | Keyless GitHub attestations exist for public repos; `gh attestation verify` documented in [docs/RELEASE.md](../docs/RELEASE.md) |
| Evidence room | `qat evidence-room export/verify` (`crates/qat-cli/src/evidence.rs`) | Self-contained offline kit pattern ready for a Release Evidence Bundle |
| Deterministic attack corpus | `qat wargame` (seed, iterations, fixed cases, vector digest), `bench/proofbench` (seed `0x51A71200`, corpus digest) | Replay/differential harness almost free |
| Composite verify action | [action.yml](../action.yml) | External users can verify `.qat-proof`; release receipts could be verified the same way |

### 2.2 Repo facts that constrain the design

- **29 workspace crates** ([Cargo.toml](../Cargo.toml)); workspace version `2.5.0`; `rust-version = "1.92"`; CI pins `RUST_TOOLCHAIN: '1.100.1'`.
- **135 Rust source files contain `#[test]`**; recorded workspace test result in the wave logs is **492 passed / 0 failed**; Flutter has **88** tests. (These are the baseline numbers to beat; do not re-state them as current without a fresh run.)
- **No first-class** `proptest`, `cargo-fuzz`, `cargo-mutants`, Kani, Verus, Loom, Miri or `cargo-semver-checks` adoption was found in `Cargo.toml`/CI. `qat-forge` has an internal deterministic fuzz-campaign/harness generator, but it is not coverage-guided libFuzzer in CI.
- **`unsafe` is concentrated** in `qat-hud` (6), `qat-sandbox` (5), `qat-forge` (1), `qat-immunity` (1). Much of `qat-sandbox` is Linux BPF/Landlock FFI, which **Miri cannot execute**; Miri ROI is therefore modest unless new self-contained unsafe code appears.
- **Concurrency primitives are not pervasive**; DoS-style `Arc<Mutex<…>>`/atomics are absent from the crates checked, although Tokio/Quinn are dependencies for mesh/proxy. **Loom/Shuttle are low ROI today**; protocol-level TLA+/Alloy and deterministic replay are higher leverage.
- **The public repo is synced from a private working repo.** The guard says: new receipts belong under `bench/`, `standards/`, or `docs/`; new `.state/` files are rejected. Any checked-in release evidence should therefore live under `docs/release-evidence/` (or `bench/`), and PR receipts should be CI artifacts, not committed.
- **Release attestations only run for the public repo** (or GitHub Enterprise Cloud); `.state/` and docs say no certified SLSA level, no in-toto statement, no Rekor entry is claimed today.
- **Windows is the primary dev host**, so Linux-only tooling must be scheduled on `ubuntu-24.04` and its evidence must say "Linux, x86_64, runner X", never be silently generalized to Windows.

### 2.3 Gap → consequence → fix

| Gap | Consequence today | Highest-leverage fix |
|---|---|---|
| CI pass ≠ a signed, re-derivable record | A green check is ephemeral; release claims cite prose, not receipts | Verification Receipts emitted by every required producer; aggregate manifest signed + attested |
| Changelog text is free-form; "Claim rule" is not enforced for it | A number can enter `CHANGELOG.md` without a register assertion | Fragment + `qat changelog verify`; numeric-token scan; superlative L3 rule (reuse `claims.py` logic) |
| Full-workspace + overlapping evidence re-runs | Slow PRs; duplicated compute; cache semantics unclear | Affected-only fast lane; receipts carry inputs digest + TTL; release always fresh |
| No property/formal evidence for parsers, canonicalizers, threshold math | Bugs of the class QAT has shipped (backslash, casefold, percent-decode, duplicate keys) rely on hand-written cases | Kani harnesses + proptest + differential fuzzing, with named properties |
| No API/semver gate | Breaking public API can ship in a patch release | `cargo-semver-checks` against previous tag; fragments declare required bump; verify consistency |
| No fuzz corpus/regression lane | Regressions in parsing can return | cargo-fuzz targets on Linux; minimized corpus + crashes replayed in PR fast lane |
| Release artifact provenance is not summarized/verifiable as one bundle | Consumers must collect SBOM, checksums, attestations piecemeal | Release Evidence Bundle + custom in-toto predicate + SLSA VSA; offline kit |
| Agentic CI is arriving | Agents can write code/reviews at machine speed; their self-report is not evidence | "Agents propose, engines decide"; read-only tokens; signed receipts by CI identity; human approval for specs/policy |

---

## 3. The 2026 tool landscape (verified 2026-12-26)

> All versions/dates below were checked on **2026-12-26** against primary sources: GitHub release pages/API, crates.io API, official docs/blogs, arXiv, Zenodo. Preprints are labelled. "Latest" means latest at that moment; pin exact versions.

### 3.1 Rust formal verification

| Tool | Verified current state | What it proves | Key limits / costs | QAT fit | Verdict |
|---|---|---|---|---|---|
| **Kani** | **0.69.0** (2026-12-22; Rust `beta-2026-12-22`, first 1.102 beta); **0.68.0** (2026-09-16, nightly-2026-08-21, CBMC 6.11.0); releases twice monthly | Bit-precise bounded model checking of Rust: assertion failures, panics, overflows, many UB classes; `#[kani::proof]`, `kani::any()`; function contracts (`requires`, `ensures`, `proof_for_contract`, `stub_verified`, `panics_if`, `panics_only_if`), loop contracts, autoharness; `--export-json` (unstable in 0.69, added in 0.68), `--sarif`, `kani list --format json|markdown` | Bounded (unwind/loop bounds); partial correctness for contracts; trusts CBMC/SAT solver, Rust toolchain and the harness/spec; **Linux/macOS only** (release assets, action docs); `-Z` features can change; 0.69.0 is 4 days old | **Primary formal tool.** Pure functions: scope target parse/normalize, decision preimage, ledger record preimage/codec round-trip, Sijill verification logic, quorum threshold/signature-count logic, TTL arithmetic | **Adopt** (pin 0.68.0 for blocking gate; evaluate 0.69.0 in nightly; upgrade after soak) |
| **Verus** | Stable **0.2026.12.20.7c69201** (2026-12-21); weekly releases + rolling prereleases; Linux/macOS/Windows zips | Deductive verification of a subset of Rust; specifications + proofs checked at compile time; `vstd`; supports linear types/raw-pointer reasoning; state-machine guide for concurrency | Subset of Rust; proofs require effort; SMT solver trust; not whole-crate drop-in | One flagship pure module: e.g., quorum weight/threshold invariant or escrow state machine; verify a standalone spec crate rather than existing crate wholesale | **Evaluate / small adoption** |
| **Creusot** | **0.16.0** (2026-12-02) | Deductive verification: Rust → Coma → Why3; panics/overflows/correctness with annotations | Needs opam/OCaml + Why3, specific toolchain; steep setup; research-oriented | Only if QAT adopts Why3; not now | **Skip for now** |
| **Prusti** | Prototype, active (repo pushed 2026-12-11); Viper backend; prebuilt Ubuntu/Windows/macOS binaries; `cargo prusti` / `prusti-rustc` | Absence of panics/overflows and contract correctness on a Rust subset | Prototype verifier; research tool; not designed for whole monorepo | Possible small panic-freedom checks; Kani covers more with less setup | **Skip for now** |
| **Flux** | Active refinement-type checker plugin; nightly-oriented; online demo | Refinement types for Rust: numeric/index/range invariants at compile time | Research-grade; nightly coupling; annotation effort | Small numeric modules (TTL/expiry, index bounds) if it matures | **Watch** |
| **Miri** | Rust nightly component; POPL 2026 paper "Miri: Practical Undefined Behavior Detection for Rust"; `cargo miri test`; `-Zmiri-many-seeds`, `-Zmiri-tree-borrows`, strict provenance, deterministic concurrency | UB in a *specific execution*: OOB, UAF, uninit, alignment, data races, weak-memory, aliasing models (experimental) | One execution per seed; no FFI/network/platform APIs; not a soundness proof; not for crypto RNG | Low ROI today (safe Rust + syscall-heavy unsafe). Use on any new self-contained unsafe parser/codec; `qat-hud`/`qat-sandbox` are FFI-bound | **Evaluate narrowly** |
| **Loom** | **0.7.3** (2026-11-07) | Exhaustive exploration of interleavings for modeled sync primitives | Requires `cfg(loom)` test variants; models, not whole program | Low ROI (little shared-memory concurrency today) | **Watch** |
| **Shuttle** | Active (awslabs); randomized concurrency testing, deterministic replay on failure | Finds concurrency bugs under randomized schedules | Same modeling effort; randomized | If mesh/quorum add shared-state concurrency | **Watch** |
| **TLA+ / Apalache** | **Apalache 0.63.0** (released 2026-11-10; notes dated 2026-11-09); symbolic TLA+ → SMT (Z3/cvc5); inductive invariants + bounded executions; TLC explicit-state | Safety/liveness invariants of a high-level protocol model | Model-vs-code gap; bounded params; state-space/time; needs model + conformance tests | Quorum certificates, escrow release/revoke, revocation/TTL, mesh join, ledger anchor/DAG | **Adopt for protocol** |
| **Alloy** | **6.2.0** (latest; released 2025-01-09; CLI + LSP added); Java 17+, runnable JAR, Windows zip | Bounded relational modeling; finding counterexamples to structural invariants | Bounded; no liveness; small models; Java | Structural invariants: capability lattice, DAG acyclicity, quorum sets, escrow transitions | **Adopt for structure** |
| **Lean 4** | **4.36.0** (2026-11-16); trusted kernel; `#print axioms`, `lean4checker`, `comparator` + independent kernels | Full theorem proving; highest assurance; used by Cedar, SampCert, Strata, Waimea, Anneal, Veil | Highest effort; requires proof engineering; compiler/runtime in TCB if executing | Only a flagship spec (e.g., release-claim logic or a core protocol invariant), not routine CI | **Evaluate strategically** |

**Adjacent 2026 results worth knowing (all evidence that specs, differential testing and release gates matter more than tool count):**

- **AlphaProof Code / Signal** — ~4.0M lines Lean, ~15k lines human-vetted specs, ~15k Arm semantics; machine-code security proofs of libsignal; first such result for unmodified compiled code of a widely deployed crypto implementation; **preprint**, code released ([arXiv:2612.26424](https://arxiv.org/abs/2612.26424); [google-deepmind/code-verification](https://github.com/google-deepmind/code-verification)).
- **Cedar** — verified evaluator/authorizer/validator; queries sound+complete; ~100M differential random tests nightly; **release gate** ties model, proofs and differential tests together ([cedar-spec](https://github.com/cedar-policy/cedar-spec); [ETAPS slides](https://leodemoura.github.io/static/etaps-industry-2026/)).
- **Anneal (Google zerocopy)** — Lean specs in Rust doc comments; `cargo anneal verify` pipeline Charon → Aeneas → Lean; designed for AI agents to write unsafe Rust *and* prove it ([zerocopy/anneal](https://github.com/google/zerocopy/tree/main/anneal)).
- **Veil** — distributed protocols verified in Lean; 16 case studies, 87.5% verified in <15s (slides); [verse-lab/veil](https://github.com/verse-lab/veil).
- **Move borrow checker** — 39,000 lines Lean metatheory; 27 working days with Claude vs estimated 5–6 months (slides). AI did proof repair and routine cases; humans supplied novel strategies.
- **Harmonic Aristotle** — IMO 2025 gold with formal Lean proofs; Verina 96.8% (slides). Shows agentic proof search is real; does not remove the need for human-vetted specs.

**Kani notes that matter for QAT's plan**

- Installation: `cargo install --locked kani-verifier --version 0.68.0` then `cargo kani setup` ([README](https://github.com/model-checking/kani)); CI: use a direct pinned install on `ubuntu-24.04` rather than the Marketplace action, because the action docs state only Ubuntu 20.04/x86_64 is supported and QAT should not depend on a stale action matrix. (Alternatively use `model-checking/kani-github-action@<pinned-version>` on `ubuntu-24.04` after verifying it works.)
- Structured output: 0.68.0 added `--export-json` for structured verification results and SARIF output; 0.69.0 added `kani list --format json|markdown` (writes under `<target-dir>/kani/`), reports vacuous harnesses as failures, and adds `panics_if`/`panics_only_if`.
- Contracts: `#[kani::requires(...)]`, `#[kani::ensures(|r| ...)]`, `#[kani::proof_for_contract(f)]`, `#[kani::stub_verified(f)]`; docs still show `-Z function-contracts` on CBMC ([contracts reference](https://model-checking.github.io/kani/reference/experimental/contracts.html)). Treat as experimental; start with plain proof harnesses.
- Kani proves **partial correctness** for contracts and checks recursion by induction; it does **not** prove termination. Harnesses can be vacuous — 0.69.0 now fails vacuous contract harnesses. Every QAT claim must state bounds/assumptions.

### 3.2 Property-based testing, fuzzing, mutation, test runners

| Tool | Verified current state | What it gives QAT | Use / caveat |
|---|---|---|---|
| **proptest** | **1.12.0** (2026-10-10; MSRV 1.88); shrinking, regression files, forks/timeouts | Generator-based properties for parsers/canonicalizers/codecs; shrinking produces minimal counterexamples | **Adopt** for scope target/percent-decode/canonical JSON/ledger codec; pin seed + case count; `PROPTEST_CASES`; verify the exact seed env/config for the pinned version |
| **Bolero** | **0.13.7** (2026-10-03) | One harness run as property test, fuzzer, or Kani (`cargo bolero test <name> --engine kani`; Kani `--tests` for proofs inside test modules) | **Evaluate**: saves writing three harnesses; not required for the first slice |
| **cargo-fuzz** (libFuzzer) | **0.13.2** (2026-06-09); `init`, `add`, `run`, `fmt`, `tmin`, `cmin`, `coverage`; requires nightly + C++ toolchain | Coverage-guided fuzzing; corpus minimization; crash repro | **Adopt on Linux CI only.** README: x86-64/AArch64 Unix-like, **not Windows**; nightly required. Keep corpus in repo or artifact cache; record corpus digest |
| **AFL++ / cargo-afl** | AFL++ **5.02c** (2026-07-26 packaging); cargo-afl **0.18.2** (2026-05-11), stable Rust, CMPLOG | Second engine for sustained campaigns; CMPLOG helps magic-value checks | **Optional, later.** One 2026 study reported cargo-fuzz ~22.8k exec/s vs cargo-afl ~2.5k exec/s on four targets (single study, not a benchmark); corpus size differed. Start with libFuzzer only |
| **OSS-Fuzz / ClusterFuzzLite** | OSS-Fuzz supports Rust (libFuzzer/AFL++/Honggfuzz); ClusterFuzzLite supports Rust | Continuous fuzzing infrastructure, corpus management, crash dedup | **Evaluate** if QAT qualifies for OSS-Fuzz; otherwise self-hosted nightly `cargo fuzz` |
| **cargo-mutants** | **27.1.0** (2026-06-02) + unreleased improvements; `--in-diff`, `--shard`, `--test-tool nextest`, `--list --json`, `mutants.out/outcomes.json`, JSON with diffs/timestamps, GitHub annotations | Detects weak tests; "in-diff" mode gates only changed code | **Adopt** on trust-spine crates; mutation score is a proxy, not correctness; skip generated/FFI/test-only code; use timeouts + nextest |
| **cargo-nextest** | **0.9.154** (2026-12-14; MSRV 1.91); process-per-test, partitions/shards, archive/reuse, record/replay/rerun, JUnit/machine-readable, Miri + cargo-mutants integrations | Faster CI, flaky-test control, machine-readable receipts, selective reruns | **Adopt**; does **not** run doctests → keep `cargo test --doc`; `rdeps()` filtersets can select reverse-dependency tests |
| **cargo-llvm-cov** | **0.9.4** (2026-12-06) | Source-based coverage for trends and test-gap targeting | **Adopt as advisory**; never a quality gate by percentage alone |
| **cargo-difftests** | **0.6.1** (2024-02-24; stale, low adoption) | LLVM-coverage-based selective retesting | **Do not depend on it**; the idea is sound, the tool is stale. Implement changed-crate selection via `cargo metadata` + nextest `rdeps()` |
| **cargo-affected** | Small community tool (`huuff/cargo-affected`) | Lists workspace crates affected by a git diff | **Evaluate**; easy to replicate in ~50 lines of `cargo metadata` + git diff if trust is a concern |

### 3.3 Deterministic simulation and differential testing

| System | 2026 state | Idea QAT can steal | QAT applicability |
|---|---|---|---|
| **FoundationDB** | Deterministic simulation framework testing every feature under faults; CACM 2023 / SIGMOD 2021 [paper](https://dl.acm.org/doi/fullHtml/10.1145/3592838) | Simulate time/network/disk; seeded, replayable runs | QAT is not a database; steal seed + deterministic clock/network + fault injection for mesh/quorum only |
| **TigerBeetle VOPR** | Protocol-aware DST; [2026-08-20 blog](https://tigerbeetle.com/blog/2026-08-20-protocol-aware-dst/) | Assert *internal* invariants at every replica, not just API-level; safety hierarchy; logical + physical determinism | Model quorum/ledger invariants explicitly; add checkers that observe internal state |
| **Antithesis** | Deterministic hypervisor; Multiverse Debugger (nanosecond rewind/branch); [agentic time-travel](https://antithesis.com/blog/2026/time-traveling-agents/) (2026-10-15) via plugin/`snouty runs exec`; etcd/CNCF work (2026-04-09) | Deterministic repro + agent-driven debugging/validation before PR review | **Commercial; optional.** Best fit if QAT wants true whole-system fault simulation; not required for the first slice |
| **turmoil / turmoil-net** | turmoil-net **0.1.0** (2026-05-04): deterministic simulated socket stack; swap `tokio::net` for `turmoil_net::shim::tokio::net` | Deterministic network + time in tests | Mesh/QUIC may not be simulatable (QUIC/UDP); use for TCP/UDP-style adapters if added |
| **madsim** | Deterministic simulation; MadSim-Byz (SRDS 2026 tool paper; [Zenodo](https://zenodo.org/records/21347937)) for Byzantine faults | Deterministic distributed protocol simulation | Evaluate for mesh/quorum; requires runtime swap |
| **Shuttle / Loom** | Randomized / exhaustive thread interleavings | Concurrency schedule exploration | Low ROI now; use if new shared-memory concurrency |
| **Stateright** | Embedded Rust model checker for distributed protocols | Protocol model checking without leaving Rust | Alternative to TLA+ if the team prefers Rust |
| **Cedar's differential testing** | ~100M Lean↔Rust random comparisons nightly; release gate | Cross-implementation differential testing at massive scale | **Direct precedent** for QAT's Rust CLI ↔ wasm ↔ JS verifiers and proxy ↔ brain |

**QAT's own differential harness is the cheapest high-value piece.** The repo already has: conformance vectors + manifest pinning the wasm hash ([standards/conformance](../standards/conformance/CONFORMANCE.md)), three verifier implementations (Rust CLI `qat proof verify`, wasm `qat-evidence-verify`/`qat_verify.wasm`, browser JS in `docs/verify.html`), a seeded `qat wargame` with vector digest, recorded proofs, and deterministic proofbench runs. A differential job that feeds (a) conformance vectors, (b) tampered mutations, and (c) fuzz-generated inputs to all implementations and asserts identical verdicts/heads/reasons is a Cedar-shaped release gate with almost no new infrastructure.

### 3.4 Proof-carrying CI, attestations and supply chain

**Standards (shipped):**

- **in-toto Statement v1** — `_type: "https://in-toto.io/Statement/v1"`, `subject` with digests, `predicateType`, `predicate` ([spec](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)). The wire format for receipts.
- **SLSA v1.2** — Approved; adds the **Source Track** alongside the Build Track; includes **Verification Summary Attestation** predicate `https://slsa.dev/verification_summary/v1` with `verifier`, `timeVerified`, `resourceUri`, `policy` (uri+digest), `inputAttestations`, `verificationResult`, `verifiedLevels`, `dependencyLevels`, `slsaVersion` ([spec index](https://slsa.dev/spec/v1.2/); [VSA](https://slsa.dev/spec/v1.2/verification_summary); [what's new](https://slsa.dev/spec/v1.2/whats-new)). SLSA v1.2 is the current Approved specification (released Nov 2025). **QAT's release workflow today is not a certified SLSA Build L3 setup** (single workflow, tag-pinned actions, no dedicated generator) — say so.
- **GitHub artifact attestations** — Sigstore-signed, transparency-logged; `actions/attest@v4` supports **custom predicates** (`predicate-type`, `predicate` or `predicate-path`, up to 16 MB, ≤1024 subjects) and outputs `bundle-path`; provenance and SBOM modes too. Permissions: `id-token: write`, `attestations: write`, `artifact-metadata: write`. Public repos use Sigstore public good; private/internal use GitHub private Sigstore and require GitHub Enterprise Cloud; not supported on GHES ([actions/attest README](https://github.com/actions/attest)). Verify with `gh attestation verify` (online) or `--bundle` (offline). QAT already uses `actions/attest-build-provenance@v4.2.2` and `actions/attest-sbom@v4.1.0` in `release.yml`.
- **Sigstore** — Rekor v1 remains the default for the public-good instance "for the foreseeable future" (2026-06-28 [blog](https://blog.sigstore.dev/rekor-evolution/)); **Rekor v2 is available and opt-in**, compatible with cosign, sigstore-go, sigstore-python, sigstore-rust, etc.; `sigstore-rs` is not v2-compatible at that writing. Do not hard-code Rekor v2; do not assume v1 forever. For QAT the pragmatic path is GitHub attestations + `gh`/cosign verification; native QAT bundle verification is a later option.
- **crates.io Trusted Publishing** — OIDC-based publishing from GitHub Actions, no long-lived crates.io token; first release must be manual; token exchanged via `rust-lang/crates-io-auth-action` (short-lived, revoked at job end); use a tag/`workflow_dispatch` publishing workflow (not `pull_request_target`/`workflow_run`) ([crates.io dev update](https://blog.rust-lang.org/2025/07/11/crates-io-development-update-2025-07/)). Worth adopting for publish jobs.

**Supply-chain tooling (shipped):**

| Tool | Verified version | Role |
|---|---|---|
| `cargo-audit` | 0.23.0 pinned in QAT CI | RustSec advisory scan (already blocking) |
| `cargo-deny` | **0.22.3** (2026-12-03) | licenses, bans (duplicate versions), advisories, sources; `cargo deny check` |
| `cargo-vet` | **0.10.5** (2026-12-09) | human-audited dependency trust sets; `cargo vet` |
| `cargo-auditable` | active (RustSec) | embeds dependency metadata in binaries; can extract SBOM from shipped binary |
| `cargo-cyclonedx` | QAT pins 0.5.10 | CycloneDX SBOM generation + merge script |
| `zizmor` | **1.33.1** (2026-11-22; Windows binary available) | Static analysis of GitHub Actions for security issues; run on `.github/workflows` |
| `actionlint` | — | workflow syntax/shellcheck/expression lint |
| GitHub Actions **workflow lockfiles** | GA 2026-10-28 | keep readable tags while running exact locked commits; `gh actions-lock`; Dependabot sync; "Require lockfile" policy; stale check in CI ([changelog](https://blog.github.com/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available/)) |
| `pull_request_target` default block | enforced 2026-12-02 | affected public repos block `pull_request_target` unless an event policy allows it; use `pull_request` ([changelog](https://blog.github.com/changelog/2026-12-02-github-actions-will-block-pull-request-target-by-default-in-affected-public-repo/)) |
| OpenSSF Scorecard | current v5-era shipped; **v6 conformance roadmap proposed, not shipped** | Use current checks as advisory; do not claim v6/OSPS conformance |

**"Proof-carrying CI" is a pattern, not a product.** No standardized "proof-carrying CI" format was found; the shipped primitives are in-toto Statements + DSSE, SLSA provenance/VSAs, Sigstore bundles, and verifiers (`gh attestation verify`, `slsa-verifier`, `cosign`). QAT's contribution can be a *native* receipt that is also wrapped in those standards.

### 3.5 AI-assisted proof/review and agentic CI

| Thing | State (verified) | Implication for QAT |
|---|---|---|
| **AlphaProof Code** | Preprint 2026-12-16; Signal machine-code proofs; 4M Lean lines; 15k human-vetted specs | AI can scale proof writing; specs + trusted kernel are the anchors. Never accept an AI "proof" without kernel checking and human-approved specs |
| **HarnessLLM** (ICSE 2026) | "Rust Verification Harness Generation with Large Language Models" (DOI [10.1145/3744916.3773122](https://dl.acm.org/doi/10.1145/3744916.3773122)); full text not accessible from this environment (403) | LLM-generated Kani harnesses are an active research area; treat as draft harnesses for human review + CI checking |
| **Project Zero: Fuzzilli vs BigSleep** | 2026-10-27; 45 vs 37 actionable V8 vulns in six months; ~25% production overlap, ~60% experiment; complementary strengths | Keep fuzzing and agentic review; neither replaces the other; agent review is not evidence |
| **OpenAI Aardvark** | Announced 2025-10-30 as agentic security researcher; later surfaced as **Codex Security** research preview (2026-03-06 update referenced on OpenAI's localized page) | External AI security agents are useful for finding candidates; still require reproducible PoCs and human triage; QAT's "redacted proof-of-finding" engine should treat their output as untrusted input |
| **Claude Code GitHub Actions** | Official Action runs Claude in workflows; triggered by `@claude` comments or prompts on events; can create/merge PRs; requires secrets/OAuth token ([docs](https://code.claude.com/docs/en/github-actions)) | Powerful, but needs strict permissions, no secrets on fork PRs, human approval for merges |
| **GitHub Agentic Workflows** | **GA 2026-10-28**; Markdown → Actions YAML; read-only by default; sandboxed container behind Agent Workflow Firewall; safe outputs; threat-detection job; microVM isolation; `gh aw`; Copilot or BYO agent ([changelog](https://blog.github.com/changelog/2026-10-28-github-agentic-workflows-generally-available/)) | The closest shipped "agentic CI" platform; its safeguards (read-only, safe outputs, threat detection) match the "propose, don't sign" model |
| **CI/CD prompt injection** | Preprint 2026-11-04: 16,335 trials, 11 models, 0.2%–52.2% susceptibility; up to 7.6% staged commands (4.6% excluding harmless echo) ([Zenodo](https://zenodo.org/records/23954257)) | Treat PR text, issue text, logs and fetched web content as attacker-controlled; least privilege; no release keys exposed to agent jobs |
| **OBAAF** | Preprint 2026-10-06; taint-bounded authority, 8 requirements, 3-lane architecture; **no empirical results; control plane specified, not implemented** ([Zenodo](https://zenodo.org/records/23622566)) | Useful design vocabulary (input admission → proposal → approval → application → release); do not claim compliance |

**Operating rule for QAT:** agents may open PRs containing code, tests, Kani/Verus harnesses, TLA+/Alloy models, changelog fragments and review comments. They may not author receipts/evidence files, possess release-signing keys, approve their own specs/policy changes, or satisfy a required producer. CI signs what actually ran, bound to the OIDC identity; humans approve spec/policy diffs; deterministic engines decide pass/fail.

### 3.6 Changelog and release automation

| Tool | Verified current state | What QAT can use | Limitation for "evidence-gated" changelog |
|---|---|---|---|
| **release-plz** | **v0.5.1** (2026-12-26, same day); generates changelog via git-cliff, bumps versions from Conventional Commits + cargo-semver-checks, opens release PR, publishes to cargo registry; GitHub Action | Version bump/semver orchestration and release PR plumbing | Its changelog text is commit/PR-derived; it does not verify numeric claims against receipts |
| **git-cliff** | **2.14.2** (2026-09-18); conventional commits, custom parsers, templating, monorepo | Render narrative sections or fallback notes | Free text from commits is not evidence; must not be the source of numeric claims |
| **release-please / changesets** | Active in other ecosystems | Not needed for Rust here | Same limitation |
| **Keep a Changelog 1.1.0 / SemVer 2.0.0** | QAT already follows both | Keep format; don't invent a new one | — |
| **QAT's own** | `claims/CLAIMS.json` + `claims check`; `claims/CHANGELOG.md`; `scripts/check_public_tree.py` | The assertion re-derivation, public corrections policy, and anti-entry-loss guard are exactly the primitives an evidence-gated changelog needs | Currently scoped to benchmark claims, not release notes |

**No off-the-shelf tool was found (2026-12-26) that renders a Keep-a-Changelog entry from signed in-toto/Sigstore receipts and re-derives its numeric claims.** This is a real gap and a small, defensible differentiator for QAT. Recommended split: **release-plz/git-cliff for versioning and plumbing; QAT's fragment + receipt renderer as the source of truth for CHANGELOG text and evidence links.**

**Why fragments instead of commit messages:** (1) commit messages are unverified free text; (2) fragments can carry structured claims, assertions, caveats and `not_claimed`; (3) they are reviewable like code and conflict-resolvable; (4) they work in a monorepo with multiple crates; (5) they make the "no number without a receipt" rule enforceable at PR time.

---

## 4. Recommended 2026 stack: adopt, evaluate, avoid

### 4.1 Adopt now (Phase 1–2)

| Layer | Tool (pin) | Where it runs | Role in the engine |
|---|---|---|---|
| Test runner | **cargo-nextest 0.9.154** | Windows + Linux | JUnit/JSON receipts; affected filters via `rdeps()`; partitions; retries recorded |
| API/semver | **cargo-semver-checks 0.52.0** (Rust 1.93+; 279 lints) | Linux (or Windows binary) | Gate public API breaks on changed crates; fragment `semver` must agree; exit 100 = violation, 101 = error |
| Mutation | **cargo-mutants 27.1.0** | Linux (and Windows where fast) | `--in-diff` on trust-spine changes; `--test-tool nextest`; outcomes JSON receipt |
| Properties | **proptest 1.12.0** | Both | Seeded property suites; regression files checked in |
| Bounded proof | **Kani 0.68.0** (blocking) / **0.69.0** (nightly evaluation) | Ubuntu 24.04 | Trust-spine harnesses; JSON/SARIF output |
| Fuzzing | **cargo-fuzz 0.13.2** | Ubuntu 24.04 | Parser targets + corpus; nightly campaigns; PR regression replay |
| Differential | Existing `standards/conformance` + new differential driver | Ubuntu 24.04 + Node + Python | CLI ↔ wasm ↔ JS; proxy ↔ brain; wargame vectors |
| Actions security | **zizmor 1.33.1** + actionlint | Ubuntu 24.04 | Gate on workflow security/lint; SARIF |
| Dependency policy | **cargo-deny 0.22.3**, **cargo-audit 0.23.0**, **cargo-vet 0.10.5** | Ubuntu 24.04 | Advisories/licenses/bans/sources; audit trust sets (vet after setup) |
| SBOM | **cargo-cyclonedx** (current pin) + `cargo-auditable` | Ubuntu 24.04 | Release SBOM + embedded dependency metadata |
| Attestations | **GitHub artifact attestations** (`actions/attest@v4` custom predicate; keep build-provenance/SBOM) + `gh attestation verify` | GitHub Actions | Keyless signature + transparency log for receipts and artifacts |
| Release versioning | **release-plz 0.5.1** (or hand-bumped tag) + **git-cliff 2.14.2** (optional) | Linux | Version bump/release PR; not the source of evidence |
| Coverage | **cargo-llvm-cov 0.9.4** | Ubuntu 24.04 | Advisory coverage receipt/trend |
| Java models | **Apalache 0.63.0** and/or **Alloy 6.2.0** | Ubuntu 24.04 (Java 17+) | Protocol/structural invariants |

### 4.2 Evaluate (after the first release with receipts)

- **Verus 0.2026.12.20.7c69201** — one pure invariant module (quorum threshold math or escrow state machine) in a standalone crate; prove the property, then tie to production code via shared constants/vectors.
- **Bolero 0.13.7** — unified harness for proptest/fuzz/Kani once there are multiple harness types.
- **AFL++ 5.02c / cargo-afl 0.18.2** — only if libFuzzer coverage plateaus or for sustained multi-core campaigns.
- **Miri** — on isolated self-contained unsafe code (not Linux BPF/Landlock FFI).
- **Loom / Shuttle** — only if new shared-memory concurrency is introduced.
- **turmoil-net 0.1.0 / madsim** — if mesh/quorum networking is restructured to be runtime-injectable; note QUIC may not be simulatable.
- **Lean 4.36.0** — only for a flagship machine-checked spec (e.g., release-claim logic or core protocol invariant) with a named owner; use `#print axioms`, `lean4checker`, `comparator` discipline.
- **Antithesis** — commercial deterministic simulation + agentic Multiverse Debugger; strong fit if QAT moves into distributed runtime assurance; not required for the repo-verification engine.
- **AI review agents** — Claude Code GitHub Actions / GitHub Agentic Workflows / Codex Security: advisory only; log model/version/prompt hash/output digest; never a required producer.

### 4.3 Avoid as evidence (now)

- **AI review comments or agent self-reports as proof** — even with citations; they are leads, not evidence.
- **Coverage percentage or mutation score alone** — both are proxies; a 100% coverage suite can assert nothing.
- **Full-workspace proof attempts** — Kani/Verus on all 29 crates would burn months; verify the narrow TCB surfaces.
- **`cargo-difftests` as a dependency** — stale since 2024; implement selection directly.
- **OpenSSF Scorecard v6 / OSPS conformance claims** — proposed/roadmap; claim only what current Scorecard checks report.
- **SLSA level claims** — QAT has provenance attestations, not a certified L3 build platform; say "SLSA provenance predicate via GitHub attestations", not "SLSA L3".
- **"Verified" without scope** — always name the property, bounds, assumptions, tool version and platform.
- **Unpinned toolchains / actions** — pin Kani, cargo-semver-checks, cargo-mutants, cargo-fuzz, zizmor, Rust, and (ideally) action commits or workflow lockfiles.

---

## 5. Architecture: the Continuously Proving Repo

### 5.1 Name and scope

Call the verification plane **Aegis Verify** (the verification/changelog engine of Aegis Omega). It has three subsystems:

1. **Evidence producers** — existing and new checks that emit machine-readable outputs, each invoked by a pinned tool at a pinned version.
2. **Receipt engine** — wraps producer outputs into signed Verification Receipts (in-toto Statements with a QAT predicate) and an aggregate Release Evidence Bundle (REB); re-derives assertions.
3. **Changelog engine** — fragments → verified claims → rendered Keep-a-Changelog entries + `CHANGELOG.evidence.json`; refuses unsupported numbers/superlatives.

It composes with the other research tracks: task-1's cryptography/receipt standards determine the signing/envelope strategy; task-2's sandbox/replay work supplies deterministic replay for runtime evidence; this document covers build-time verification and release evidence.

### 5.2 Design principles

1. **Every number is a claim; every claim is a receipt.** No receipt → no numeric claim in the changelog.
2. **Re-derive, don't trust.** A receipt's summary is a convenience. The verifier re-computes assertions from raw evidence (JSONL, JUnit, SARIF, solver logs) exactly as `qat_bench claims check` already does.
3. **Signed, offline-verifiable, and optionally transparency-logged.** QAT-native Ed25519 for sovereignty/offline; GitHub/Sigstore keyless attestations for ecosystem interop and public existence.
4. **Scope honesty.** Every receipt lists what ran, what did not run, bounds, seeds, platform, tool versions, and limitations. `not_run` is distinct from `pass`.
5. **Agents propose; deterministic engines decide.** Agent output is untrusted input. Only CI identity signs.
6. **Append-only, dated, superseding.** Corrections create a new receipt/claim revision (`supersedes`); never silently edit published evidence (existing `claims/CHANGELOG.md` policy).
7. **Cheap by default, deep on release.** PR lane uses affected checks + short budgets; release lane re-runs everything fresh and requires independent reproduction for L2.
8. **Fail closed, with explicit waivers.** Missing required producer, stale receipt, unpinned key, or verification error blocks the gate. A waiver is itself a signed, reasoned record with an expiry and approver.

### 5.3 Data flow

```
  PR / merge / tag
        │
        ▼
  verify/policy/verify.toml  ──►  planned producer set (by changed paths, gate, level)
        │
        ▼
  producers (pinned): nextest · semver-checks · mutants · proptest · Kani · Verus ·
  Apalache/Alloy · cargo-fuzz · Miri · conformance differential · wargame ·
  cargo-audit/deny/vet · zizmor/actionlint · SBOM · build/attest
        │  raw outputs (JUnit/JSON/SARIF/logs/corpus digests)
        ▼
  receipt builder ──► per-producer Verification Receipt (in-toto Statement + predicate)
        │              QAT Ed25519 signature (optional/parallel) + GitHub attestation (keyless)
        ▼
  aggregate Release Evidence Manifest ──► REB = receipts + raw evidence + SBOM + checksums + policy
        │                                    + changelog evidence + attestation bundles + proof
        ▼
  qat evidence verify  (offline, re-derives)  ──►  gate: pass / fail / not_claimed
        │
        ▼
  qat changelog render/verify ──► CHANGELOG.md + CHANGELOG.evidence.json + docs/release-evidence/<ver>/
        │
        ▼
  release-plz / tag / build / attest / publish
```

### 5.4 Proposed repository layout

```
verify/
  policy/verify.toml              # gate rules, path rules, levels, required producers
  producers.toml                  # producer registry: id, command, version, platform, determinism class, output schema
  keys/ci-ed25519.pub             # pinned CI attestation public key (rotated via signed policy change)
  templates/changelog.md.j2       # deterministic renderer template
  specs/
    tla/Quorum.tla, Escrow.tla    # Apalache/TLC models (+ .cfg)
    alloy/Ledger.als, Scope.als   # Alloy models
    verus/quorum_threshold.rs     # Verus specs/proofs (optional)
changes/                          # changelog fragments (one per user-visible change)
  20261226-evidence-engine.md
crates/
  qat-scope/src/kani_proofs.rs    # #[cfg(kani)] harnesses (or tests/kani_*.rs)
  qat-ledger/src/kani_proofs.rs
  qat-quorum/src/kani_proofs.rs
  qat-scope/fuzz/                 # cargo-fuzz project (or crates/qat-scope/fuzz)
docs/
  release-evidence/<version>/     # committed REB index + manifests + public receipts (allowed by public-tree guard)
  CLAIMS.md                       # add generated "release claims" table
schemas/
  verification-receipt.schema.json
  release-evidence-manifest.schema.json
  changelog-evidence.schema.json
python/qat_evidence/              # Phase 1 prototype (stdlib + shares qat_bench logic)
```

Notes:

- PR receipts and raw fuzz corpora are CI artifacts (not committed); the *published* REB and its manifest are committed under `docs/release-evidence/` because the public-tree guard allows new receipts under `docs/`, `bench/` or `standards/`.
- `.state/` cannot receive new receipts (guard). Do not put evidence there.
- Keep `claims/CLAIMS.json` as the benchmark claim register; add release claims under `docs/release-evidence/<version>/claims.json` (or extend the same schema with a `scope: release` field — a lead decision).

### 5.5 Producer registry (proposed)

| Producer ID | Tool / pinned version | Command sketch | Platform | Determinism class | Gate |
|---|---|---|---|---|---|
| `rust.fmt` | rustfmt (pinned 1.100.1) | `cargo fmt --all -- --check` | both | deterministic | PR |
| `rust.clippy` | clippy (pinned) | `cargo clippy --workspace --all-targets --locked -- -D warnings` | both | deterministic | PR (advisory first) |
| `rust.tests.affected` | cargo-nextest 0.9.154 | `cargo nextest run --locked --profile ci -E 'rdeps(<changed crates>)'` (plus doctests separately) | both | deterministic | PR |
| `rust.tests.full` | cargo-nextest 0.9.154 + `cargo test --doc` | `cargo nextest run --workspace --locked --profile ci`; `cargo test --doc --workspace --locked` | both | deterministic | main/release |
| `rust.semver` | cargo-semver-checks 0.52.0 | `cargo semver-checks --baseline-rev <base> --all-features` (per changed crate or workspace) | Linux | deterministic | PR |
| `rust.mutants.in-diff` | cargo-mutants 27.1.0 | `cargo mutants --in-diff <pr.diff> -p <crate> --test-tool nextest --jobs 4 --timeout 60 --list --json`; then run | Linux | stochastic (timeouts/sharding); record exact config | PR (trust spine) / nightly full |
| `rust.proptest` | proptest 1.12.0 | `PROPTEST_CASES=2048 cargo nextest run -p <crate> -E 'test(/prop_/)'` with recorded seed | both | seeded deterministic | PR (short) / nightly (long) |
| `rust.kani.<area>` | Kani 0.68.0 (0.69.0 nightly) | `cargo kani -p <crate> --harness <harness-name> --output-format terse --sarif <out>` or `--export-json` | Ubuntu 24.04 | deterministic given pinned tool/solver/timeout | main/release (subset on PR) |
| `rust.verus.<area>` | Verus 0.2026.12.20.7c69201 | `verus --crate-type lib verify/verus/<module>.rs` | Ubuntu 24.04 | deterministic | main/release |
| `spec.tla.<model>` | Apalache 0.63.0 | `apalache-mc check --inv=<Inv> --length=<N> verify/specs/tla/<model>.tla` | Ubuntu 24.04 (Java) | deterministic given solver/seed | nightly/release |
| `spec.alloy.<model>` | Alloy 6.2.0 | `java -jar org.alloytools.alloy.dist.jar exec -q -c "check <Cmd>" verify/specs/alloy/<model>.als` | Ubuntu 24.04 (Java 17+) | deterministic | nightly/release |
| `rust.fuzz.<target>.regression` | cargo-fuzz 0.13.2 | replay corpus + minimized crash inputs; assert no crash | Ubuntu 24.04 | deterministic replay | PR |
| `rust.fuzz.<target>.campaign` | cargo-fuzz 0.13.2 | `cargo +nightly fuzz run <target> -- -max_total_time=<N> -seed=<S>`; record corpus digest + hours | Ubuntu 24.04 | stochastic; evidence = time + corpus + crash count | nightly |
| `rust.miri.<crate>` | Miri (pinned nightly) | `cargo +nightly miri test -p <crate> --target x86_64-unknown-linux-gnu`; `MIRIFLAGS="-Zmiri-many-seeds=0..8 -Zmiri-strict-provenance"` | Ubuntu 24.04 | seeded deterministic per seed | nightly (selected crates) |
| `conformance.differential` | Python + Node + built binaries | run `standards/conformance/conformance.py`; drive CLI/wasm/JS on vectors + mutations + generated corpus; compare verdicts | Ubuntu 24.04 | deterministic | PR + release |
| `wargame.regression` | qat-cli release/debug | `qat wargame --iterations <N> --seed <S> --child --proof-out ...`; compare vector digest/verdicts to recorded | both | deterministic | PR/main |
| `supply.advisories` | cargo-audit 0.23.0; cargo-deny 0.22.3 | `cargo audit --file Cargo.lock`; `cargo deny check` | Ubuntu 24.04 | deterministic given advisory DB snapshot; record DB commit/date | PR/release |
| `supply.audits` | cargo-vet 0.10.5 | `cargo vet --locked` | Linux | deterministic | main/release |
| `supply.actions` | zizmor 1.33.1; actionlint | `zizmor --format sarif .github/workflows > ...`; `actionlint` | Ubuntu 24.04 | deterministic | PR |
| `supply.sbom` | cargo-cyclonedx + merge-cyclonedx.py + cargo-auditable | generate/merge SBOM; extract embedded dependency metadata | Ubuntu 24.04 | deterministic | release/main |
| `release.build` | cargo (pinned) | `cargo build --release -p qat-cli --locked`; record binary sha256 + repo digest | both | deterministic given toolchain | release |
| `release.attest` | actions/attest@v4; gh | attest artifacts + receipt predicate; `gh attestation verify` | GitHub | deterministic verification | release |
| `changelog.verify` | qat evidence engine | `qat changelog verify --version <v> --receipts docs/release-evidence/<v>` | both | deterministic | PR (fragments) + release |
| `ai.review` | agent/model | advisory record only | any | advisory | never required |

**Determinism classes** (must be recorded; defines what "replay" means):

- `deterministic` — same inputs + pinned toolchain/config ⇒ same verdict; the verifier can re-run and expect identical result. (Kani/Verus/Apalache verdicts fall here *if* solver/timeouts are pinned; record solver version and seeds; counterexample traces may differ.)
- `seeded-deterministic` — same seed ⇒ same execution (proptest, Miri many-seeds, DST).
- `stochastic-bounded` — time/seed/CPU-bounded search (fuzzing, mutation with timeouts). Evidence = configuration + corpus + duration + results; replay is via saved crash inputs/corpus, not re-running the search.
- `advisory` — model/agent review; never satisfies a required producer.

### 5.6 Verification Receipt (VR)

**Design decision:** the wire format is an **in-toto Statement v1** whose `predicateType` is QAT's URI and whose predicate contains the receipt body. This makes it directly attestable with `actions/attest` custom-predicate support and verifiable with `gh attestation verify`/Sigstore tooling. QAT also signs the canonical Statement (or a detached hash of it) with a dedicated Ed25519 CI key so an offline verifier with a pinned public key needs nothing else. Both signatures are recorded; either can be required by policy.

Proposed predicate URI: `https://qat.steadywrk.app/attestations/verification-receipt/v1` (the exact domain is a lead decision; must be stable and documented).

**Subject:** `git-tree` digest (path/size/sha256 manifest, independent of commit SHA), `Cargo.lock` digest, and artifact digests for build/release receipts.

**Predicate fields (v1 draft):**

| Field | Meaning |
|---|---|
| `schema` | `qat.verification-receipt.v1` |
| `receipt_id` | ULID/UUID; also content-addressed digest in manifest |
| `issued_at` | RFC 3339 UTC |
| `issuer` | CI identity: repository, workflow, ref, commit SHA, run_id, run_attempt, job, OIDC claims hash; `kind`: `ci-workflow` / `local` / `external-verifier` |
| `subject[]` | name + digest map (`sha256`, optional `blake3`) |
| `policy` | `{uri, sha256, profile, required_level}` |
| `environment` | OS, image, runner class, host fingerprint (non-secret), toolchain versions, tool digests, container digest, timezone |
| `producer` | `{id, version, command[], class, started_at, ended_at, inputs[], outputs[{name, sha256, media_type, size}], result{}, assertions[], replay{...}, limitations[]}` |
| `claims[]` | `{id, text, level, assertions[{producer, kind, path, value, holds}], caveats, supersedes}` — the only place numbers may be cited from |
| `verdict` | `{status: pass|fail|not_run, failed_producers[], policy_violations[], required_missing[]}` |
| `attestations[]` | GitHub/Sigstore bundle references, Rekor log index (if any), QAT signature refs |
| `limits[]` | Explicit statement of what this receipt does not establish |

**Why a `git-tree` digest as well as a commit SHA:** commit SHAs change on rebase and differ between the private and public repos; a path/size/sha256 tree manifest is portable and re-derivable from a tarball. The commit SHA is still recorded for provenance. QAT's `.gitattributes` already forces LF for proof files where bytes matter; the tree digest must define line-ending policy.

**Canonicalization:** DSSE PAE (`DSSE envelope`) for the in-toto envelope; JSON Canonicalization Scheme (RFC 8785) or the existing QAT canonical encoder for the native signature preimage. **Do not assume QAT's `canonical_json` is JCS**; write golden vectors and test both. Signatures cover the exact bytes defined by the spec, not "pretty JSON".

**Example receipt (abridged; valid JSON):**

```json
{
  "schema": "qat.verification-receipt.v1",
  "receipt_id": "vr-01JGF7Q9Z6K3M2V8T4R5W1X0YB",
  "issued_at": "2026-12-26T18:40:12Z",
  "issuer": {
    "kind": "ci-workflow",
    "repository": "Yousofalali/qat",
    "workflow": ".github/workflows/verify.yml",
    "ref": "refs/heads/main",
    "commit": "04b43bb0000000000000000000000000000000000",
    "run_id": "12345678901",
    "run_attempt": 1,
    "job": "verify-linux",
    "oidc_claims_sha256": "b1d0c0ffee00000000000000000000000000000000000000000000000000000000"
  },
  "subject": [
    {"name": "git-tree", "digest": {"sha256": "9f2c5a6d7e8b1a2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef012345"}},
    {"name": "Cargo.lock", "digest": {"sha256": "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809"}}
  ],
  "policy": {
    "uri": "https://github.com/Yousofalali/qat/blob/04b43bb/verify/policy/verify.toml",
    "sha256": "c0ffee0000000000000000000000000000000000000000000000000000000000",
    "profile": "release",
    "required_level": "L1"
  },
  "environment": {
    "os": "ubuntu-24.04",
    "runner": "github-hosted",
    "arch": "x86_64",
    "rustc": "1.100.1",
    "cargo": "1.100.1",
    "kani": "0.68.0",
    "cargo_nextest": "0.9.154",
    "cargo_semver_checks": "0.52.0",
    "tool_digests": {"cargo-kani": "sha256:aa11..."}
  },
  "producer": {
    "id": "rust.tests.affected",
    "version": "1",
    "class": "deterministic",
    "command": ["cargo", "nextest", "run", "--workspace", "--locked", "--profile", "ci", "-E", "rdeps(qat-scope) || rdeps(qat-brain)"],
    "started_at": "2026-12-26T18:31:05Z",
    "ended_at": "2026-12-26T18:35:44Z",
    "inputs": [{"name": "Cargo.lock", "digest": {"sha256": "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809"}}],
    "outputs": [
      {"name": "nextest-run.json", "sha256": "d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef01234567", "media_type": "application/json"},
      {"name": "junit.xml", "sha256": "f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789a", "media_type": "application/junit+xml"}
    ],
    "result": {"tests_run": 184, "passed": 184, "failed": 0, "skipped": 0, "retries": 1, "flaky_tests": ["qat_brain::tests::race"]},
    "assertions": [
      {"id": "tests.all_pass", "kind": "equals", "path": "result.failed", "value": 0, "holds": true},
      {"id": "tests.count", "kind": "equals", "path": "result.tests_run", "value": 184, "holds": true}
    ],
    "replay": {"command": "cargo nextest run --workspace --locked --profile ci -E 'rdeps(qat-scope) || rdeps(qat-brain)'", "deterministic": true, "seed": null, "reruns": 1, "flaky": true},
    "limitations": ["Affected-crate selection only; not a full-workspace run.", "One retry occurred; see flaky_tests."]
  },
  "claims": [
    {
      "id": "QATREL-2026-12-26-001",
      "text": "On the Linux x64 release-gate run, the affected test set for qat-scope and qat-brain ran 184 tests: 184 passed and 0 failed (1 flaky retry, disclosed).",
      "level": "L1",
      "assertions": [
        {"producer": "rust.tests.affected", "kind": "equals", "path": "result.failed", "value": 0},
        {"producer": "rust.tests.affected", "kind": "equals", "path": "result.tests_run", "value": 184},
        {"producer": "rust.tests.affected", "kind": "equals", "path": "result.passed", "value": 184}
      ],
      "caveats": "Affected-crate selection; Linux runner only; one test required one retry. Not a full-workspace claim.",
      "supersedes": null
    }
  ],
  "verdict": {"status": "pass", "failed_producers": [], "policy_violations": [], "required_missing": []},
  "attestations": [
    {"type": "github-artifact-attestation", "predicate_type": "https://qat.steadywrk.app/attestations/verification-receipt/v1", "bundle": "receipts/vr-01JGF7Q9Z6K3M2V8T4R5W1X0YB.jsonl", "bundle_sha256": "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"},
    {"type": "qat-ed25519", "key_id": "ci-ed25519-2026", "signature": "ed25519:..."}
  ],
  "limits": [
    "Unreferenced artifacts and unrun producers are out of scope; absence of a producer is not evidence of absence of a defect.",
    "Bindings prove what this CI identity recorded; they do not prove the runner/toolchain was uncompromised.",
    "Test, Kani, mutation and fuzz results establish only the stated properties/bounds; see each producer's limitations."
  ]
}
```

**JSON Schema draft:** see Appendix A. The schema must be versioned; consumers ignore unknown fields (in-toto parsing rule); `predicateType` changes on breaking changes.

### 5.7 Release Evidence Bundle (REB)

`docs/release-evidence/<version>/` (committed) or a signed zip artifact (published) containing:

```
docs/release-evidence/2.6.0/
  README.md                     # human index: claims, caveats, verify steps, non-claims
  MANIFEST.json                 # digests of everything below + commit/tag/policy + verdict
  claims.json                   # release claim register (assertion-level)
  receipts/
    vr-....json                 # in-toto Statements (or predicates)
    vr-....sig                  # QAT Ed25519 signature(s)
    bundles/*.jsonl             # GitHub/Sigstore attestation bundles (if public)
  raw/
    junit.xml, nextest-run.json, kani.json, semver.json,
    mutants.out/outcomes.json, proptest-seeds.json, fuzz-corpus.sha256,
    conformance-report.json, wargame.json, zizmor.sarif, audit.log, ...
  sbom/qat-<version>.cdx.json
  changelog/CHANGELOG.evidence.json
  SHA256SUMS
  VERIFY.md                     # exact offline commands (qat + gh/cosign)
```

**Manifest schema (draft):**

```json
{
  "schema": "qat.release-evidence-manifest.v1",
  "version": "2.6.0",
  "tag": "v2.6.0",
  "commit": "…",
  "tree_sha256": "…",
  "base": "v2.5.0",
  "generated_at": "2026-12-26T19:00:00Z",
  "policy": {"uri": "…", "sha256": "…", "profile": "release"},
  "levels": {"build": "L2", "changelog": "L1", "tests": "L2"},
  "producers": [
    {"id": "rust.tests.full", "receipt": "receipts/vr-....json", "receipt_sha256": "…", "status": "pass", "level": "L2"}
  ],
  "claims": "claims.json",
  "changelog": {"evidence": "changelog/CHANGELOG.evidence.json", "changelog_sha256": "…"},
  "artifacts": [
    {"name": "qat-v2.6.0-x86_64-pc-windows-msvc.zip", "sha256": "…", "attestation": "…"}
  ],
  "verdict": {"status": "pass", "failed": [], "waivers": []},
  "verification": {
    "offline": ["qat evidence verify docs/release-evidence/2.6.0", "qat changelog verify --version 2.6.0"],
    "attestation": ["gh attestation verify <asset> --repo Yousofalali/qat"]
  },
  "signatures": [{"type": "qat-ed25519", "key_id": "release-evidence-2026", "signature": "…"}]
}
```

**REB verification algorithm (`qat evidence verify <dir>`):**

1. Parse and schema-check `MANIFEST.json`; verify its signature(s) against pinned keys (`verify/keys/*.pub`); fail closed on unknown keys in release mode.
2. Recompute and compare every `SHA256SUMS`/manifest digest; reject extra unlisted files in `receipts/` and `raw/` (or flag them).
3. For each required producer in policy: receipt exists, status `pass`, policy digest matches, subject tree/Cargo.lock match MANIFEST, not expired, platform matches the allowed matrix.
4. For each receipt: verify in-toto Statement + (if present) GitHub/Sigstore attestation bundle; verify QAT Ed25519 signature; check `verdict` consistency with producer assertions.
5. For each claim: re-derive assertions from `raw/` outputs (not from the receipt's cached booleans); ensure every digit/superlative in claim text is covered; level rules.
6. Verify changelog evidence against the same claims and CHANGELOG bytes; ensure no existing entries were removed (compare to base tag; reuse `check_public_tree` logic).
7. Output a machine-readable verdict + human summary; exit 0 only on full pass; exit 1 on unsupported claim/citation; exit 2 on verification/tool error; exit 3 usage/internal. Write `verify-report.json` with per-check details.

### 5.8 Changelog engine

**Fragment format** (Markdown + YAML front matter; one file per user-visible change):

```markdown
---
id: 20261226-evidence-engine
title: "Evidence-gated changelog and verification receipts"
kind: feat                    # feat | fix | security | perf | refactor | docs | chore
scope: [qat-cli, qat-evidence-verify, qat-scope]
semver: minor                 # patch | minor | major (must agree with cargo-semver-checks + Cargo.toml)
issues: [123]
claims:
  - id: QATREL-2026-12-26-001
    level: L1
    text: "`qat changelog verify` re-derives every numeric changelog claim from signed receipts; on the 36-vector conformance corpus all 36 verdicts matched across Rust CLI, wasm and JS."
    producers: [conformance.differential]
    assertions:
      - {producer: conformance.differential, kind: equals, path: result.mismatches, value: 0}
      - {producer: conformance.differential, kind: equals, path: result.vectors, value: 36}
    caveats: "36 fixed vectors + generated mutations; not a proof of verifier correctness."
    evidence_required: [conformance.differential, rust.tests.affected, changelog.verify]
not_claimed:
  - "No claim that the browser verifier is hardened against a malicious local page; it is a verifier, not a sandbox."
  - "No SLSA level is claimed."
---

`qat changelog verify` refuses any numeric or superlative statement that is not backed by a re-derived receipt. The renderer is deterministic: fragments + receipts + policy reproduce the same changelog bytes on Windows and Linux.
```

**Rendered changelog entry:**

```markdown
## [2.6.0] - 2026-12-26

**The Evidence Engine release.** Every number below re-derives from a signed receipt.

- **Evidence-gated changelog** — `qat changelog verify` re-derives every numeric changelog claim from signed receipts; on the 36-vector conformance corpus all 36 verdicts matched across Rust CLI, wasm and JS. Evidence: [QATREL-2026-12-26-001 · L1](docs/release-evidence/2.6.0/README.md#qatrel-2026-12-26-001) <!-- evidence: QATREL-2026-12-26-001 receipt:sha256:… -->
- **Security: …** — …

### Not claimed in this release

- No SLSA level is claimed; GitHub artifact attestations are provenance, not a certified build platform.
- …
```

Design rules:

1. **Numbers in prose are citations.** The renderer/validator extracts numeric tokens from the bullet and claim text and requires each to be covered by an assertion (value or a documented derived value). This generalizes `claims.py`'s existing token scan.
2. **Superlatives require L3 + human review.** Reuse the existing rule: "first", "only", "fastest", "most", "best", "100%", etc. at L0–L2 fail. (QAT's claim checker already does this for benchmark claims.)
3. **No silent edits.** `qat changelog verify` re-renders the new release section from fragments + receipts and byte-compares to `CHANGELOG.md`; manual edits to claims fail. Corrections are new dated entries + `supersedes` (mirroring `claims/CHANGELOG.md`).
4. **`narrative: true`** is allowed for non-quantitative bullets (e.g., "improved error message") only with a reviewer identity and a link to a receipt/output that at least proves the commit exists; must not contain digits/superlatives unless backed.
5. **`not_claimed` is generated**, not optional: failed/absent optional producers and explicit "not shipped" items appear under a *Not claimed* section. QAT's existing changelog already does this by hand; make it mechanical.
6. **Semver consistency:** fragment `semver` × `cargo-semver-checks` result × Cargo.toml bump × tag must agree. If cargo-semver-checks says a major break and the bump is minor, fail the release gate.
7. **Entry-loss guard:** reuse `scripts/check_public_tree.py` semantics; the renderer is append-only relative to the base tag.
8. **Deterministic rendering:** sort fragments by `(kind priority, id)`, fixed date from the release metadata (UTC), no wall-clock in output; CRLF normalization; a golden test on a fixture changelog guarantees byte-identical output across Windows/Linux.

**Exit codes:** `0` verified; `1` unsupported numeric/superlative claim or citation mismatch; `2` evidence verification/signature/digest error; `3` usage/internal. (Mirroring cargo-semver-checks' distinct 100/101 style with documented codes.)

**Bad-fragment examples that must fail:**

| Fragment text | Failure |
|---|---|
| "Makes the proxy 10x faster" (no receipt, no L3) | numeric token not covered; comparative/superlative requires L2 baseline + L3 |
| "First verified MCP firewall" | superlative at L1 |
| "All 184 tests passed" while raw JUnit says 183 | assertion re-derivation fails |
| Claim cites receipt signed by key not in `verify/keys/` | fail closed in release mode |
| Required producer `rust.kani.scope` missing | `required_missing` → gate fail |
| Stale receipt from an older tree | subject digest mismatch → fail |
| Bullet contains a number not in any claim | unsupported numeric → fail |

### 5.9 The policy engine

- **Format:** small TOML/JSON file (`verify/policy/verify.toml`) — data, not code; reviewed via CODEOWNERS; its digest is in every receipt; a policy change requires two-person approval and triggers re-verification.
- **Gate rules:** per event/profile (`pr`, `main`, `nightly`, `release`), required producer IDs, allowed platforms, max durations, required levels, required signatures/attestations, freshness TTL, waiver policy.
- **Path rules:** map changed paths → required producers (e.g., `crates/qat-scope/**` ⇒ Kani + proptest + in-diff mutants + fuzz regression; `crates/qat-quorum/**` ⇒ TLA+/Alloy + tests; `verify/policy/**` ⇒ two-person approval; `crates/qat-evidence-verify/**` ⇒ differential conformance; `Cargo.toml`/`Cargo.lock` ⇒ supply audits + semver).
- **Levels:** extend QAT's existing L0–L4 vocabulary explicitly (see §8.2). Current register allows only L0/L1; the engine should refuse to emit L2+ until the corresponding evidence (independent reproduction, kernel-checked proof, external attestation) exists.
- **Waivers:** a waiver is a signed record with `{gate, producer, reason, approver(s), expires_at, compensating_control}`; it never changes the claim level; the changelog must list waived gaps under *Not claimed*. Default: no waivers for release gates on TCB crates.
- **Why not Cedar/OPA for policy?** OPA/Rego is common for CI policy, and Cedar is the verified-authorization gold standard, but adding either for v1 is unnecessary. Start with a deterministic, unit-tested action-policy evaluator (property-tested; same semantics in Python/Rust when the verifier is ported). If QAT later ships an authorization product for CI, Cedar's verified evaluator/authorizer + differential model testing is the reference design — not a dependency to take casually.

### 5.10 How agents are allowed to participate

| Agent action | Allowed? | Controls |
|---|---|---|
| Open PR with code/tests/harnesses/specs | Yes | Normal PR review; agents get read-only tokens; no repo secrets on fork events; sandboxed runner |
| Write Kani/Verus/TLA+/Alloy specs or harnesses | Yes, as proposal | Spec/harness files are CODEOWNERS-protected; human approves; CI checks; specs listed in receipt with hash |
| Write changelog fragments/claims | Yes, as proposal | Numeric claims must cite receipts; narrative bullets need reviewer; verifier re-derives |
| Triage failures, run local tooling, draft reviews | Yes | Treat fetched text/logs as untrusted input; least privilege; no signing keys |
| Author/edit receipts, manifest, signatures, policy | **No** | Receipts generated only by CI jobs; policy changes require human approvers; keys in protected environments/unavailable to agent jobs |
| Hold release keys or publish releases | **No** | Release job uses protected environment + OIDC/keyless; human tag approval; agents cannot approve their own work |
| Self-attest "verified" | **No** | Only deterministic producers + CI identity produce evidence; agent text is never a required producer |

---

## 6. Artifact schemas and commands

### 6.1 Proposed CLI surface

Keep existing commands; add an `evidence` group and a `changelog` group (naming is a lead decision; a Python module can prototype before Rust CLI changes):

```text
qat evidence create --producer <id> --plan verify/producers.toml --out <file>
qat evidence verify <dir-or-receipt> [--keys verify/keys] [--policy verify/policy/verify.toml] [--json]
qat evidence bundle build --version <v> --tag <tag> --out docs/release-evidence/<v>
qat evidence reproduce --bundle docs/release-evidence/<v> [--runner <id>] [--json]
qat changelog lint [--fragments changes/] [--base <ref>]
qat changelog render --version <v> --base <ref> [--write]
qat changelog verify --version <v> [--receipts docs/release-evidence/<v>] [--changelog CHANGELOG.md]
qat policy explain --event pull_request --changed <paths...>
```

Exit codes: `0` pass; `1` claim/citation/policy violation; `2` evidence or signature verification error; `3` usage/internal. All commands support `--json` with a stable schema. The verifier must be usable with **no network** and with **only stdlib** in the Python prototype.

**Minimal Phase-1 implementation (no new Rust crate yet):**

- `python/qat_evidence/` (new): fragment parser (YAML subset or JSON sidecar), receipt/schema validation, manifest digests, claim assertion re-derivation (reuse `qat_bench.claims._check_assertion` patterns), changelog renderer, `__main__.py`.
- `.github/workflows/verify.yml` (new, or extend `ci.yml`): emits receipts per job, uploads artifacts, aggregates on main/release, runs `python -m qat_evidence changelog verify`.
- `schemas/*.schema.json`: three schemas; validate in CI.
- `changes/`: start with fragments for the next release; add `changes/README.md` with the format and rules.
- `verify/policy/verify.toml` + `verify/producers.toml` + `verify/keys/ci-ed25519.pub`.
- `verify/tests/`: tamper tests (modify one byte of receipt, manifest, raw evidence, changelog; expect failure), golden render tests, determinism test (same output on Windows/Linux), offline verify test in a clean checkout.

### 6.2 Existing tool commands (copy-paste ready)

**Fast lane (Linux; mirror Windows where supported):**

```bash
# 1. Tests: affected crates + their reverse dependencies; doctests separately
cargo nextest run --locked --profile ci -E 'rdeps(qat-scope) || rdeps(qat-brain)'
cargo test --doc --workspace --locked

# 2. API/semver gate against the base tag (exit 100 = semver violation, 101 = tool error)
cargo semver-checks --baseline-rev "$BASE_REF" --all-features

# 3. Properties (seeded; record seed + cases in the receipt)
PROPTEST_CASES=2048 cargo nextest run -p qat-scope -p qat-ledger -E 'test(/prop_/)'

# 4. Workflow security + lint
zizmor --format sarif .github/workflows > target/zizmor.sarif
actionlint

# 5. Dependency policy
cargo audit --file Cargo.lock
cargo deny check advisories bans licenses sources
```

**Trust-spine proofs (Ubuntu 24.04):**

```bash
# Kani: pin the version; install once per job
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
cargo kani -p qat-scope --harness check_target_no_panic --output-format terse --sarif target/kani-scope.sarif
cargo kani -p qat-ledger --harness check_record_preimage_deterministic --output-format terse --sarif target/kani-ledger.sarif
# 0.69.0 evaluation (separate non-blocking job):
# cargo kani -p qat-quorum --harness check_quorum_threshold --export-json target/kani-quorum.json

# Verus (optional flagship; stable release, not rolling)
./verus --crate-type lib verify/verus/quorum_threshold.rs

# Protocol models
apalache-mc check --inv=Safety --length=8 verify/specs/tla/Quorum.tla
java -jar org.alloytools.alloy.dist.jar exec -q -c "check LedgerAcyclic" verify/specs/alloy/Ledger.als
```

**Mutation (PR-safe, in-diff):**

```bash
git diff --binary "$BASE_REF"...HEAD > target/pr.diff
cargo mutants --in-diff target/pr.diff -p qat-scope -p qat-brain \
  --test-tool nextest --jobs 4 --timeout 60 --list --json > target/mutants-list.json
# after confirming the list is non-empty and bounded:
cargo mutants --in-diff target/pr.diff -p qat-scope -p qat-brain \
  --test-tool nextest --jobs 4 --timeout 60 --output target/mutants-out
# receipt inputs: target/pr.diff sha256, mutants.out/outcomes.json, mutants.out/mutants.json
```

**Fuzzing (Linux, nightly):**

```bash
# one-time per target
cargo +nightly fuzz init
cargo +nightly fuzz add mcp_jsonrpc
# regression replay (PR; short)
cargo +nightly fuzz run mcp_jsonrpc fuzz/corpus/mcp_jsonrpc -- -runs=0
# campaign (nightly; bounded)
cargo +nightly fuzz run mcp_jsonrpc -- -max_total_time=1800 -seed=20261226
# minimize + keep crash input in corpus; tmin/cmin:
cargo +nightly fuzz tmin mcp_jsonrpc artifacts/mcp_jsonrpc/crash-<sha>
cargo +nightly fuzz cmin mcp_jsonrpc
```

**Differential verifier gate (existing assets + new driver):**

```bash
python3 standards/conformance/conformance.py --out target/conformance-report.json
node crates/qat-verify-wasm/scripts/headless_smoke.cjs
python3 scripts/verify_differential.py \
  --vectors standards/conformance/vectors \
  --cli target/release/qat \
  --wasm docs/wasm/qat_verify.wasm \
  --out target/differential-report.json
# compares: accept/reject, reason, head, bundle hash; also tamper-mutation corpus
```

**Wargame replay (existing):**

```bash
target/release/qat wargame --iterations 128 --seed 0x51A71200 --child \
  --home "$RUNNER_TEMP/qat-wg" --proof-out "$RUNNER_TEMP/wargame.qat-proof" --json > wargame.json
target/release/qat proof verify "$RUNNER_TEMP/wargame.qat-proof"
# compare vector digest/verdict counts with the recorded baseline
```

**Release evidence + attestation:**

```bash
# inside the release job after build/SBOM/checksums:
python3 -m qat_evidence bundle build --version 2.6.0 --tag v2.6.0 \
  --out docs/release-evidence/2.6.0 --receipts-dir "$RUNNER_TEMP/receipts"
python3 -m qat_evidence verify docs/release-evidence/2.6.0 --keys verify/keys --policy verify/policy/verify.toml
python3 -m qat_evidence changelog verify --version 2.6.0 --receipts docs/release-evidence/2.6.0

# custom in-toto attestation of the receipt predicate (public repo, public-good Sigstore)
#   - uses: actions/attest@v4
#     with:
#       subject-path: 'dist/**'
#       predicate-type: 'https://qat.steadywrk.app/attestations/verification-receipt/v1'
#       predicate-path: '${{ runner.temp }}/receipts/release-receipt.json'
# verify:
gh attestation verify dist/qat-v2.6.0-x86_64-unknown-linux-gnu.tar.gz --repo Yousofalali/qat
gh attestation verify dist/qat-v2.6.0-x86_64-unknown-linux-gnu.tar.gz \
  --repo Yousofalali/qat --bundle docs/release-evidence/2.6.0/receipts/bundles/asset.jsonl
```

**Sigstore interop (if using cosign instead of/alongside GitHub attestations):**

```bash
cosign sign-blob --yes --bundle receipt.bundle.json receipt.json
cosign verify-blob --bundle receipt.bundle.json \
  --certificate-identity-regexp '^https://github\.com/Yousofalali/qat/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com receipt.json
```

(Use the exact identity/issuer policy you intend; do not accept any certificate for the repo's GitHub identity without pinning ref/workflow where supported.)

---

## 7. CI topology, gates, and policy

### 7.1 Four lanes

| Lane | Trigger | Platform | Budget | Required producers (initial) |
|---|---|---|---|---|
| **PR fast** | `pull_request` | Ubuntu 24.04 (+ Windows for native-only tests) | ≤15 min p50 | fmt, affected nextest + doctests, semver (changed crates), proptest short, zizmor/actionlint, cargo-deny/audit, conformance differential (vectors + fuzz regression), changelog fragment lint, Kani on scope/brain if under budget |
| **Main proof** | push to `main` / merge queue | Ubuntu 24.04 + Windows | ≤60 min | full tests (Windows + Linux), Kani trust spine, in-diff/since-main mutants on trust spine, full conformance differential, wargame replay, SBOM, cargo-vet, sign receipts |
| **Nightly deep** | schedule | Ubuntu 24.04 | hours | fuzz campaigns, full mutation on TCB crates, Apalache/Alloy models, Verus, Miri (selected), long proptest, coverage trend, cargo-semver-checks all crates, Scorecard advisory |
| **Release** | tag `v*` or protected env | GitHub runners (all targets) | ≤90 min | fresh full re-run of all required producers, semver + version consistency, REB build, custom attestation, artifact attestations, changelog verify, independent reproduction (L2), publish |

### 7.2 Gate matrix (proposed)

| Changed path | Additional required producers |
|---|---|
| `crates/qat-scope/**` | Kani scope properties; proptest target/percent-decode; fuzz scope-target regression; mutants in-diff; conformance differential (if verifier touched) |
| `crates/qat-brain/**` | Kani decide/preimage properties; proptest canonical JSON; mutants in-diff; wargame replay |
| `crates/qat-ledger/**` | Kani record preimage/codec/Sijill logic; proptest round-trip; mutants in-diff; proofbench recorded run verify |
| `crates/qat-quorum/**` | Kani threshold/signature-count properties; TLA+/Alloy quorum model; tests |
| `crates/qat-evidence-verify/**`, `crates/qat-verify-wasm/**`, `docs/verify.html` | differential conformance across CLI/wasm/JS; Miri/fuzz if unsafe parsing; wasm rebuild hash pin |
| `crates/qat-*/src/**.rs` containing `unsafe` | Miri if self-contained; Kani with `-Z uninit-checks`/`valid-value-checks` (Kani 0.68/0.69 features) where applicable; targeted fuzz |
| `.github/workflows/**`, `action.yml` | zizmor + actionlint; two-person approval; workflow lockfile stale check |
| `Cargo.toml`, `Cargo.lock` | cargo-audit/deny/vet; semver if public API; SBOM refresh; human review |
| `verify/policy/**`, `verify/keys/**`, `changes/**` | two-person approval; policy digest update; changelog verify |
| docs only | link check; no proof producers required; changelog fragment if user-visible |

### 7.3 Caching and receipt reuse

- Key receipts by `(tree/Cargo.lock digest, producer id, tool version, config digest, platform)`. A PR may reuse a receipt from `main` **only if** all key components match, the receipt is within TTL, and policy marks the producer `reusable_on_pr = true`. Release gates **never** reuse; they re-run fresh.
- Do not cache Kani/mutation/fuzz results blindly: Kani results depend on the pinned toolchain/solver; mutation depends on timeouts; fuzz is stochastic. Cache *artifacts* (targets/corpus), not verdicts, except for deterministic producers with exact key match.
- Separate caches for Cargo target dirs (Windows/Linux), nextest archives, fuzz corpora. The corpus and its digest are evidence inputs.

### 7.4 Supply-chain hardening specific to QAT

1. Add `zizmor` + `actionlint` gates; fix findings before tightening to deny.
2. Adopt **GitHub Actions workflow lockfiles** (`gh actions-lock`) or pin actions to full SHAs; today release.yml pins release tags (its own docs say this is not SLSA L3-grade pinning).
3. Keep `permissions` minimal (`contents: read` by default; `id-token/attestations/artifact-metadata: write` only in attestation jobs), `persist-credentials: false` (already present), no `pull_request_target` (now blocked by default in affected public repos anyway).
4. Use **crates.io Trusted Publishing** for publish jobs; avoid long-lived registry tokens.
5. `cargo-auditable` on release builds; `cargo-vet` for the dependency set; publish an SBOM attestation (already).
6. Attest the release receipt itself (custom predicate) in addition to artifacts; publish the Sigstore bundles + offline verify steps in `docs/release-evidence/<v>/VERIFY.md`.
7. Do not expose signing keys to agent jobs. Release signing happens in a protected GitHub Environment with required reviewers; long-term, move CI receipts to keyless OIDC + native Sigstore bundle verification; short-term, use a dedicated CI Ed25519 key pinned in-repo.

---

## 8. Trust model: what a receipt proves and does not prove

### 8.1 Proof → assumption table

| Statement | Established by | Trust assumptions | Residual risk |
|---|---|---|---|
| "The code at tree digest T was checked by producer P with tool X at version V on platform Z" | Signed receipt + OIDC identity + attestation bundle | GitHub OIDC/Sigstore; runner integrity; tool binary integrity; policy integrity | Compromised runner, malicious action, stolen token, policy tampering |
| "Tests ran 184, 184 passed, 0 failed" | Raw JUnit/nextest JSON digest + re-derivation | Test harness correctness; tests actually assert something | Weak tests; flaky retries; test-environment differences |
| "For all inputs (within bound B), function f does not panic/overflow and satisfies S" | Kani proof (pinned version, solver, bounds) | CBMC/solver soundness; Rust semantics/compiler; harness and spec adequacy; bounds | Spec bugs; unsound modeling; bound escape; toolchain bugs |
| "For all inputs, f satisfies S" (unbounded) | Verus/Lean proof | SMT solver/Lean kernel; spec adequacy; formal model of Rust semantics | Spec bugs; trusted computing base of tool; extraction/compiler mismatch (if executed) |
| "Invariant I holds for all executions (in model)" | Apalache/TLC/Alloy model check | Model fidelity; parameter bounds; solver correctness | Model-vs-code gap; unmodeled environment; liveness not established |
| "No crash was found in H CPU-hours of fuzzing from corpus C" | Fuzzer logs + corpus digest + duration | Fuzzer/toolchain; harness coverage; oracle | Absence of evidence ≠ evidence of absence; harness blind spots |
| "Changed code is sufficiently tested" | Mutation outcomes + in-diff scope | Equivalent-mutant assumptions; test oracle; timeouts | Mutation score is a proxy; untested paths outside diff; timeout artifacts |
| "No semver violation" | cargo-semver-checks run | rustdoc JSON fidelity; lint coverage (not all violations covered) | Missed classes (generics/lifetimes/subset features); tool error (exit 101) must not be read as pass |
| "The artifact came from this workflow/commit" | GitHub artifact attestation | GitHub OIDC/Sigstore, Rekor inclusion, Fulcio roots | Account/workflow compromise; mutable refs (use lockfiles + protected env) |
| "The changelog statements match the evidence" | `qat changelog verify` re-derivation | Receipts valid; fragments complete; token coverage heuristic | Omitted caveats; prose nuance; evidence that is valid but not representative |
| "No vulnerabilities" | **Nothing here proves this** | — | Do not claim; say what was checked and what was not |

### 8.2 Claim levels (extending QAT's existing vocabulary)

QAT already defines L0–L4 and enforces: only L0/L1 registered for Bench v0; L2 requires a pre-registered baseline; L3/L4 require external entrants and independent reproduction; superlatives require L3 ([docs/BENCHMARKS.md](../docs/BENCHMARKS.md), `claims.py`). The verification engine should **use the same ordering**, with explicit definitions:

| Level | Definition for verification/release claims | Minimum evidence | Superlatives? |
|---|---|---|---|
| **L0** | Observation / artifact exists | Hashed artifact or host report | No |
| **L1** | Measured on one recorded host/runner | Signed receipt with raw evidence, re-derivable assertions, pinned tools/platform | No |
| **L2** | Independently reproduced (or pre-registered baseline for comparative claims) | L1 + second independent run (different runner/host, clean checkout) with same verdict; or pre-registered baseline | No |
| **L3** | Property proved under stated assumptions, or independently reproduced + reviewed | Kernel/model-checked proof (Kani/Verus/TLA+/Alloy/Lean) with scope/bounds, or external independent reproduction + human review | Yes, with review |
| **L4** | L3 + external attestation/transparency log + independent third-party verification/audit | e.g., public Sigstore/Rekor inclusion + independent verifier/audit; external audit where claimed | Yes |

Rules: the **claim** level is the minimum level supported by its evidence, never higher; a receipt may contain a higher-level producer (e.g., Kani proof) but the claim's wording must match what was proved; `not_run`/waived never counts; the changelog renderer prints the level; a claim's level can be lowered by project policy (e.g., L1 on PR receipts, L2 only after independent reproduction).

### 8.3 Verifier TCB and bootstrap

- **Start Python, port to Rust/wasm.** A Python verifier is fast to build and audit; port the canonical signature/digest/assertion verification to `qat-evidence-verify` (wasm) so `docs/verify.html` can verify receipts offline in the same way it verifies proofs. Then differential-test the three implementations (Python/Rust/JS) on generated receipts — dogfooding the same cross-implementation rule.
- **Pin keys in-repo.** `verify/keys/ci-ed25519.pub` and `verify/keys/release-evidence-2026.pub`; rotation is a signed policy PR. Verification without a pinned key is "self-consistent-only" (existing QAT semantics), not a pass for release.
- **Policy digest binding.** Receipts include policy `sha256`; verifier rejects mismatches. Policy changes cannot retroactively rewrite what a past gate required.
- **Avoid circular trust.** The verifier binary itself should be built from a reviewed commit and its digest recorded; release evidence includes the verifier version. Bootstrap with the current CLI + a human-run first release; later, wasm verification in the browser provides an independent implementation.
- **Offline first.** `qat evidence verify` must work with no network; network is only needed to check Rekor/log freshness or download bundles. If offline, report which attestations were cryptographically verified locally vs. not checked.

---

## 9. Ten-to-hundred-x impact model

> These are **planning estimates** to validate after Phase 1, not measured results. Label them as such in any external document.

| Lever | Mechanism | Before | After | Multiplier | How to measure |
|---|---|---|---|---|---|
| Release docs & evidence | Fragments + assertions + signed receipts + deterministic renderer | Hours of manual cross-check; unsupported numbers possible | Minutes; every number re-derived; unsupported claims fail | **10–100x** engineering time; 0 unsupported numeric claims | Time from code freeze to verified REB; count of unbacked numeric claims (target 0) |
| PR feedback | Affected-crate/test selection with nextest + receipt cache (PR only) | Full workspace + overlapping evidence workflows | Changed crates + dependents; skip unchanged deterministic producers with valid cache | **5–20x** on typical PRs | p50/p95 gate time; CI minutes per PR; false-negative rate on seeded regressions |
| Mutation | `--in-diff` + sharding + nextest integration | Whole-workspace mutation impractical | Tens of mutants per PR on TCB crates | **10–100x** wall-clock on typical PRs | Mutants run vs changed lines; MISSED count; elapsed |
| Kani callers | Contracts + `stub_verified` + per-harness caching (0.68/0.69) | Re-verify deep callees at every call site (unwind explosion) | Verify callee once, replace calls with contract | **Often >10x** per harness (estimate; measure) | Harness elapsed time with/without contracts; property count; vacuity failures |
| Differential conformance | Feed vectors + mutations + generated inputs to CLI/wasm/JS + proxy/brain | Hand-written cases only | Automated millions of cheap comparisons (Cedar did ~100M/night) | **10–100x** input volume / bug yield on parser surfaces (estimate) | Inputs compared/night; mismatches; escaped regressions |
| Fuzzing | Continuous libFuzzer campaigns with corpus regression | No coverage-guided fuzzing | 24/7 CPU-hours; corpus grows; crashes minimized | Not a clean multiplier; **10–100x** more executions than hand tests | Executions/s; corpus size; time-to-first-crash; regressions caught |
| Release verification | Offline REB verify + `gh attestation verify` | Re-run CI or trust prose | Seconds/minutes; no network | **10–100x** reviewer time | Offline verify duration; reviewer sign-off time |
| Incident replay | Seed + recorded transcript/proof + deterministic replay | Flaky CI reproduced by re-running | Replay a recorded failure deterministically | **100–1000x** for reproduction (qualitative) | Time to reproduce a known failure; replay determinism rate |

**Guardrails for the claims:**

- Do not say "10x fewer bugs" without measurement; say "10x less time to assemble verified release evidence" and instrument it.
- Do not say "formally verified" for property tests, fuzzing or model checking; name the property, tool, bounds, assumptions and platform.
- Do not say "100% test coverage" or "zero vulnerabilities"; say what was run and what remains unverified.
- Do not count `not_run`/waived/agent-reviewed items as passed.

---

## 10. Minimal implementation plan

**Goal of the first release (Phase 1):** the next QAT release ships with a signed, offline-verifiable Release Evidence Bundle, and `CHANGELOG.md` is rendered from verified fragments; a PR cannot add a numeric/superlative claim without evidence. No formal methods are required for this phase.

### Phase 0 — freeze the contract (1–2 days, no new tooling)

1. Agree the schema names/URIs and the level definitions (this memo's Appendix A/B/C as starting drafts); decide `qat evidence` vs `qat verify` naming.
2. Add `changes/README.md`, `verify/policy/verify.toml`, `verify/producers.toml`, `verify/keys/` placeholders, `schemas/` drafts.
3. Pick the next release's fragments; write them for the changes already on `feat/aegis-omega`.
4. Record baseline metrics: PR gate duration, CI minutes, current claims count, changelog build time.

### Phase 1 — evidence-gated changelog + receipts (week 1)

5. Implement `python/qat_evidence/` prototype:
   - fragment parser/validator; claim assertion re-derivation (reuse `qat_bench.claims`); manifest/SHA256SUMS builder; changelog renderer; `verify` command; offline; tamper tests.
   - Add `qat evidence create/verify` CLI later (Rust) once the Python contract is stable.
6. Extend CI: a new `verify.yml` (or `ci.yml` jobs) emits receipts for existing checks:
   - `rust.tests.full` (nextest + doctests), `conformance.differential` (existing conformance + wasm rebuild + headless smoke), `wargame.regression`, `supply.advisories`, `release.build`.
   - Add `cargo-semver-checks` on changed crates; add `zizmor` + `actionlint`; add `cargo-deny`.
   - In `release.yml`, add `actions/attest@v4` custom-predicate attestation of the release receipt; store bundle + REB under `docs/release-evidence/<version>/`.
7. Sign: issue a dedicated CI Ed25519 key (protected env; two custodians); sign receipt/manifests; pin public key; document rotation. For keyless interop, also attest via GitHub OIDC.
8. Gate: `changelog verify` required on PRs touching `CHANGELOG.md`/`changes/`; release job refuses tag unless `evidence verify` + `changelog verify` pass.
9. Acceptance tests:
   - fresh-clone offline verify passes;
   - modifying one byte in receipt/raw evidence/manifest/changelog causes failure;
   - numeric claim without receipt fails; superlative at L1 fails; stale/absent required producer fails;
   - rendering is byte-identical on Windows and Linux;
   - `check_public_tree.py` still passes; old changelog entries preserved.

### Phase 2 — proof, properties, differential fuzzing (weeks 2–3)

10. **Kani harnesses** (Ubuntu 24.04; pin 0.68.0; 0.69.0 nightly):
    - `qat-scope`: arbitrary-input no-panic; target normalization idempotence; percent-decode fixed point/residual rejection; domain/case/Arabic normalization properties; engine default-deny + expiry/revocation dominance.
    - `qat-brain`: `decide` totality/determinism; canonical JSON uniqueness for bounded values; decision preimage consistency.
    - `qat-ledger`: `record_preimage` determinism; `encode_record_body`/`decode_record_body` round-trip for bounded bodies; Sijill verify rejects tampered hash/signature/head (selected fields).
    - `qat-quorum`: `verify_quorum` threshold/duplicate/expiry/weight properties; arithmetic overflow-freedom.
    - Verify each harness is non-vacuous; record bounds/timeouts.
11. **proptest** suites for the same surfaces; check in regression files; run short on PR, long nightly.
12. **Differential conformance**: add `scripts/verify_differential.py`; replay vectors + tamper corpus across CLI/wasm/JS; add proxy/brain decision parity on the wargame corpus; compare Windows/Linux normalization semantics.
13. **cargo-fuzz** targets on Linux: `mcp_jsonrpc` (proxy parse/dispatch), `scope_target` (parse/normalize/match), `proof_bundle` (Sijill/wasm verify), `canonical_json`; short campaign nightly + corpus regression on PR; minimize crashes into corpus and convert each confirmed crash into a proptest/Kani regression.
14. **cargo-mutants `--in-diff`** on `qat-scope`, `qat-brain`, `qat-ledger`, `qat-quorum`; establish a baseline mutation score for TCB crates; gate only on "no new MISSED in changed lines" (not an absolute score at first).
15. **Affected-only PR lane**: `cargo metadata` + changed-path graph or nextest `rdeps()`; measure p50/p95 vs baseline; keep a full-suite Windows job on main/release.

### Phase 3 — protocol models and release-grade evidence (weeks 4–6)

16. **TLA+/Apalache** (or Alloy) models: quorum policy (thresholds/weights/duplicates/equivocation), escrow state machine (lock/check/release/revoke/expiry; proof-head binding; no release after revoke), ledger anchor/DAG invariants; run bounded checks nightly; write a `model_conformance.md` mapping each invariant to the Rust function/test/demo vector.
17. **Verus** (optional): one invariant module — e.g., quorum threshold arithmetic or escrow state transitions — proven in a standalone crate, with shared constants checked by a test; only if it adds assurance over Kani + TLA+.
18. **Miri** on the narrow self-contained unsafe code; **Loom/Shuttle** only if concurrency is added.
19. **L2 independent reproduction**: run the release REB production on a second host/runner (e.g., maintainer Windows box + GitHub Ubuntu) and record a signed reproduction receipt; only then claim L2 for the specific claims.
20. **SLSA VSA**: emit `https://slsa.dev/verification_summary/v1` with verified properties (build provenance present, tests/mutation/fuzz/differential results) and explicit `verifiedLevels` (do **not** claim a build level QAT cannot substantiate); publish alongside REB.
21. Optional: **GitHub Agentic Workflows** for triage/changelog drafting/test writing with read-only defaults and safe outputs; log agent provenance as advisory; never as a required producer.

**Effort estimate (planning):** Phase 0–1: ~1 engineer-week (plus review); Phase 2: ~2 engineer-weeks; Phase 3: ~2–3 engineer-weeks; ongoing: tool upgrades, flaky triage, corpus review. Agent assistance can accelerate harness/spec drafting and CI wiring, but a human must own specs, policy and release sign-off.

**First-week "minimal slice" if only 5 days are available:** fragments + `changelog verify` + receipt for existing conformance/recorded run + `cargo-semver-checks` + `zizmor`/`actionlint` + custom attestation. That alone delivers the "changelog from verifiable evidence" headline and catches API/workflow regressions.

---

## 11. Risks, anti-patterns, and overclaim traps

| Risk / trap | Why it happens | Mitigation |
|---|---|---|
| **Spec bugs / proving the wrong thing** | Harness asserts a weaker property; TLA+ model differs from code; AI-generated spec captures a bug | Human CODEOWNERS review of specs; invariant-to-code conformance tests; multiple oracles (Kani + proptest + mutation + differential); record property text + review in receipt |
| **"Verified" overclaim** | Treating Kani bounds/model/Verus subset as whole-program proof | Claim only named property + bounds + tool version + platform; use L0–L4 definitions; "Not claimed" section |
| **Vacuous Kani harnesses** | Precondition unsatisfiable or no execution reaches check | Kani 0.69.0 fails vacuous contract harnesses; independently assert coverage/“harness reached” in `--export-json` stats; review |
| **Toolchain/tool trust** | CBMC/solver/Lean kernel/rustc bugs; unpinned versions | Pin exact versions + digests; record in receipt; periodic upgrade job; rely on multiple tools for critical claims; Lean `#print axioms`/`lean4checker`/`comparator` where applicable |
| **Fuzzing theater** | No oracle, tiny harness, no corpus review, one-hour campaign claimed as assurance | Harness review; seed corpora + structure-aware generators; record CPU-hours, corpus digest; state "no crash found in H hours", not "secure" |
| **Mutation theater** | Timeouts counted as caught; untested code outside diff; equivalent mutants | Use in-diff scope; record timeout/MISSED separately; review unviable list; gate on new MISSED; not an absolute score |
| **Green-washing by cache** | Reusing stale receipts or cached verdicts at release | Receipt TTL + subject/tool/config key match; **release never reuses**; disclose cached vs fresh in manifest |
| **Changelog laundering** | Human/agent writes a bigger claim than the receipt supports; numeric token not caught by regex; implication not covered | Re-derivation + numeric/superlative token scan + human review of prose; claim text stored beside assertions; exact claim wording in changelog; `not_claimed` list |
| **Agentic CI compromise** | Prompt injection through PR/issue/log text; agent has write token/secret; agent edits evidence or policy | Read-only tokens; sandbox; no secrets on untrusted events; CODEOWNERS on policy/specs/receipts dirs; protected environment for signing; treat agent output as untrusted input; threat-detection/safe-outputs if using GitHub Agentic Workflows |
| **Signing key compromise** | Long-lived Ed25519 key in CI secrets | Dedicated key in protected env; two custodians; rotation; prefer keyless OIDC for interop; transparency log; separate keys per purpose (CI receipts vs release artifacts vs local ledger) |
| **Transparency-log dependence** | Assuming Rekor v2 default, or that GitHub attestations are offline by default | Rekor v1 remains default (2026-06-28); store bundles in REB; verify offline with `--bundle` or cosign; document which checks need network |
| **Cost explosion** | Kani/mutation/fuzz on everything; long PR gates | Narrow TCB, affected-only, sharding, budgets, nightly deep lane, measure ROI per harness/crate |
| **Windows/Linux semantic drift** | Path casefold, separators, line endings, host-specific digests | Record platform in receipt; cross-platform differential tests; normalize tree digest; benchmark claims scoped to host (QAT already does this for ProofBench) |
| **False "first/only/best"** | Marketing pressure | Existing superlative-needs-L3 rule; human review; external verification requirement; rewrite to scope-limited factual phrasing |
| **Schema churn** | Ad-hoc fields; no versioning | Versioned schema + `predicateType`; golden vectors; ignore-unknown-fields parsing; migration notes |
| **Changelog/public-tree conflict** | Renderer rewrites history or drops entries | Append-only render; byte-compare against base; keep `check_public_tree.py` in CI; corrections via `supersedes` |
| **Silent test flakes** | Retries hide flakiness; flaky test counted as pass | Receipt records retries/flaky tests; policy caps retries; flaky tests tracked separately; release requires 0 flaky on required tests or explicit waiver |
| **AI evidence inflation** | Agent writes "verified" in PR/commit/review; humans trust it | Agents cannot author receipts; receipts bound to CI identity; changelog verifier ignores agent claims; training/process note |

---

## 12. Open decisions for the lead

1. **Scope of the first release:** evidence-gated changelog only, or also Kani on `qat-scope`/`qat-ledger` in the same release? (Recommendation: changelog + receipts first; Kani as soon as the Linux job is green.)
2. **Naming/UX:** `qat evidence` + `qat changelog` vs a single `qat verify`; Python prototype vs immediate Rust/wasm. (Recommendation: Python prototype for 1 week, then Rust + wasm for offline verification; keep command names stable.)
3. **Signing model:** dedicated Ed25519 CI/release keys + GitHub keyless attestations, or keyless-first with native Sigstore bundle verification. (Recommendation: both; native Ed25519 for offline sovereignty, GitHub keyless for interop/transparency.)
4. **Where committed evidence lives:** `docs/release-evidence/<version>/` (guard-compatible) vs `bench/release-evidence/`; how much raw evidence to commit vs attach to the GitHub release (size/retention). (Recommendation: commit manifests + receipts + summaries + small raw JSON; attach large logs/corpora as release assets with digests in manifest.)
5. **Release claim register:** extend `claims/CLAIMS.json` with `scope: release` or keep separate `claims/release/CLAIMS.json`? (Recommendation: separate file with the same assertion engine to avoid confusing benchmark claims; render into `docs/CLAIMS.md`.)
6. **Level policy:** confirm the L0–L4 definitions in §8.2 and require independent reproduction (L2) for any release-note superlative; confirm whether L3 supercedes the current "external entrants" wording for proofs.
7. **Kani version:** pin 0.68.0 for blocking + 0.69.0 nightly evaluation (recommendation), or adopt 0.69.0 immediately (uses Rust 1.102 beta, 4 days old).
8. **Protocol model first:** quorum or escrow. (Recommendation: escrow first — smaller state machine, direct release-gating relevance; then quorum.)
9. **Mutation gate policy:** "no new MISSED on changed TCB lines" vs absolute score. (Recommendation: no new MISSED initially; publish the baseline.)
10. **AI involvement policy:** which agents are allowed to write specs/harnesses, and who reviews; whether agent provenance is recorded in fragments. (Recommendation: record model/tool digest + human reviewer in the fragment; never as evidence.)
11. **SLSA claims:** confirm QAT will say "GitHub artifact attestations (SLSA provenance predicate)" and not claim a build level until a dedicated generator/reproducible build is in place.
12. **Crates.io Trusted Publishing / workflow lockfiles:** schedule adoption; they change release.yml permissions/structure.

---

## 13. Primary sources

All links accessed **2026-12-26**. Release pages and APIs reflect the state on that date. Preprints are marked.

### 13.1 QAT (local, branch `feat/aegis-omega`)

- `Cargo.toml`, `claims/CLAIMS.json`, `claims/CHANGELOG.md`, `docs/CLAIMS.md`, `docs/BENCHMARKS.md`
- `python/qat_bench/claims.py`, `python/qat_bench/{runner,harness,schema,suite}.py`
- `.github/workflows/{ci,release,evidence,evidence-verify,bench-evidence,public-tree-guard}.yml`
- `scripts/{check_public_tree,release_gate,merge-cyclonedx}.py`, `action.yml`
- `crates/qat-cli/src/{evidence,receipt}.rs`; `crates/qat-scope/src/{target,engine,token,ttl}.rs`; `crates/qat-brain/src/lib.rs`; `crates/qat-ledger/src/{canonical,codec,sijill}.rs`; `crates/qat-quorum/src/lib.rs`
- `standards/conformance/`, `bench/proofbench/receipts/`, `docs/{QAT_PROOF_SPEC,RELEASE,ROADMAP}.md`, `.state/WAVE_STATE.json`

### 13.2 Formal verification

- Kani releases: https://github.com/model-checking/kani/releases/tag/kani-0.69.0 · https://github.com/model-checking/kani/releases/tag/kani-0.68.0
- Kani README / install: https://github.com/model-checking/kani · https://model-checking.github.io/kani/install-github-ci.html
- Kani contracts reference: https://model-checking.github.io/kani/reference/experimental/contracts.html
- Kani ASE 2026 paper (DOI): https://doi.org/10.1145/3832783.3834499
- Verus releases: https://github.com/verus-lang/verus/releases · guide: https://verus-lang.github.io/verus/guide/getting_started_cmd_line.html · README: https://github.com/verus-lang/verus
- Creusot: https://github.com/creusot-rs/creusot · release v0.16.0: https://github.com/creusot-rs/creusot/releases/tag/v0.16.0
- Prusti: https://github.com/prusti/prusti · guide: https://prusti.github.io/prusti/user-guide/
- Flux: https://github.com/flux-rs/flux · docs: https://flux-rs.github.io/flux/
- Miri: https://github.com/rust-lang/miri · POPL 2026 paper: https://plf.inf.ethz.ch/research/popl26-miri.html
- Loom: https://github.com/tokio-rs/loom · changelog 0.7.3: https://github.com/tokio-rs/loom/blob/main/CHANGELOG.md
- Shuttle: https://github.com/awslabs/shuttle
- Stateright: https://github.com/stateright/stateright
- Apalache: https://github.com/apalache-mc/apalache · release 0.63.0: https://github.com/apalache-mc/apalache/releases/tag/v0.63.0 · docs: https://apalache-mc.org/docs/
- Alloy: https://github.com/AlloyTools/org.alloytools.alloy/releases/tag/v6.2.0 · CLI note: https://alloytools.discourse.group/t/how-do-i-specify-options-to-alloy-6-2-cli-exec-command/538
- Lean 4.36.0: https://lean-lang.org/doc/reference/4.37.0-rc1/releases/v4.36.0/ · trust/TCB FAQ: https://lean-lang.org/faq/#tcb · validating proofs: https://lean-lang.org/doc/reference/latest/ValidatingProofs/
- ETAPS Industry Day 2026 (Cedar, Anneal, Veil, Move, Aristotle, Lean trust): https://leodemoura.github.io/static/etaps-industry-2026/
- Cedar spec: https://github.com/cedar-policy/cedar-spec
- AlphaProof Code / Signal (preprint): https://arxiv.org/abs/2612.26424 · code: https://github.com/google-deepmind/code-verification
- Anneal: https://github.com/google/zerocopy/tree/main/anneal · Veil: https://github.com/verse-lab/veil · SampCert: https://github.com/leanprover/SampCert

### 13.3 Testing, fuzzing, mutation, simulation

- proptest: https://github.com/proptest-rs/proptest · crates.io 1.12.0: https://crates.io/crates/proptest/1.12.0
- Bolero: https://github.com/camshaft/bolero · crates.io 0.13.7: https://crates.io/crates/bolero/0.13.7
- cargo-fuzz: https://github.com/rust-fuzz/cargo-fuzz · release 0.13.2: https://github.com/rust-fuzz/cargo-fuzz/releases/tag/0.13.2
- AFL++: https://github.com/AFLplusplus/AFLplusplus · cargo-afl: https://github.com/rust-fuzz/afl.rs
- OSS-Fuzz: https://github.com/google/oss-fuzz · ClusterFuzzLite: https://github.com/google/clusterfuzzlite
- cargo-mutants: https://github.com/sourcefrog/cargo-mutants · changelog: https://mutants.rs/changelog.html
- cargo-nextest: https://github.com/nextest-rs/nextest · changelog: https://nexte.st/changelog/ · machine-readable: https://nexte.st/docs/machine-readable/ · archiving: https://nexte.st/docs/ci-features/archiving/
- cargo-llvm-cov: https://github.com/taiki-e/cargo-llvm-cov · release 0.9.4: https://github.com/taiki-e/cargo-llvm-cov/releases/tag/v0.9.4
- cargo-difftests: https://github.com/dnbln/cargo-difftests · cargo-affected: https://github.com/huuff/cargo-affected
- FoundationDB deterministic simulation: https://dl.acm.org/doi/fullHtml/10.1145/3592838 · SIGMOD paper: https://dl.acm.org/doi/10.1145/3448016.3457559
- TigerBeetle protocol-aware DST: https://tigerbeetle.com/blog/2026-08-20-protocol-aware-dst/
- Antithesis: agentic time travel (2026-10-15): https://antithesis.com/blog/2026/time-traveling-agents/ · how it works: https://antithesis.com/docs/introduction/how_antithesis_works/ · etcd (2026-04-09): https://antithesis.com/blog/2026/keeping-cloud-afloat/
- turmoil: https://github.com/tokio-rs/turmoil · turmoil-net changelog: https://github.com/tokio-rs/turmoil/blob/main/crates/turmoil-net/CHANGELOG.md
- madsim: https://github.com/madsim-rs/madsim · MadSim-Byz (SRDS 2026): https://zenodo.org/records/21347937
- Project Zero, BigSleep vs Fuzzilli (2026-10-27): https://projectzero.google/2026/10/fuzzing-v-AI.html
- HarnessLLM (ICSE 2026): https://dl.acm.org/doi/10.1145/3744916.3773122

### 13.4 Attestation, supply chain, changelog

- SLSA v1.2: https://slsa.dev/spec/v1.2/ · what's new: https://slsa.dev/spec/v1.2/whats-new · VSA: https://slsa.dev/spec/v1.2/verification_summary · blog: https://slsa.dev/blog
- in-toto Statement v1: https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md
- actions/attest: https://github.com/actions/attest
- Sigstore Rekor evolution (2026-06-28): https://blog.sigstore.dev/rekor-evolution/ · docs: https://docs.sigstore.dev/
- GitHub artifact attestations docs: https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations
- cargo-vet: https://github.com/mozilla/cargo-vet · cargo-deny: https://github.com/EmbarkStudios/cargo-deny · cargo-auditable: https://github.com/rustsec/cargo-auditable
- zizmor: https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1 · docs: https://docs.zizmor.sh/ · actionlint: https://github.com/rhysd/actionlint
- GitHub Actions workflow lockfiles GA (2026-10-28): https://blog.github.com/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available/
- `pull_request_target` block (2026-12-02): https://blog.github.com/changelog/2026-12-02-github-actions-will-block-pull-request-target-by-default-in-affected-public-repo/
- crates.io Trusted Publishing: https://blog.rust-lang.org/2025/07/11/crates-io-development-update-2025-07/ · docs: https://crates.io/docs/trusted-publishing
- OpenSSF Scorecard: https://github.com/ossf/scorecard
- release-plz: https://github.com/release-plz/release-plz/releases/tag/release-plz-v0.5.1 · docs: https://release-plz.dev/
- git-cliff: https://github.com/orhun/git-cliff/releases/tag/v2.14.2 · docs: https://git-cliff.org/docs
- Keep a Changelog 1.1.0: https://keepachangelog.com/en/1.1.0/ · SemVer 2.0.0: https://semver.org/spec/v2.0.0.html

### 13.5 Agentic CI and security

- Claude Code GitHub Actions: https://code.claude.com/docs/en/github-actions
- GitHub Agentic Workflows GA (2026-10-28): https://blog.github.com/changelog/2026-10-28-github-agentic-workflows-generally-available/ · docs: https://github.github.com/gh-aw/
- OpenAI Aardvark (2025-10-30): https://openai.com/index/introducing-aardvark/
- "Depth of Compromise" (preprint, 2026-11-04): https://zenodo.org/records/23954257
- "Untrusted Text, Trusted Tokens" (preprint, 2026-10-06): https://zenodo.org/records/23622566
- QAT `docs/QAT_PROOF_SPEC.md`, `docs/RELEASE.md`, `docs/THREAT_MODEL.md`, `docs/PRIVACY.md`

---

## Appendix A — Verification Receipt JSON Schema (draft)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://qat.steadywrk.app/schemas/verification-receipt.v1.schema.json",
  "title": "QAT Verification Receipt v1 (predicate)",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema", "receipt_id", "issued_at", "issuer", "subject", "policy", "environment", "producer", "claims", "verdict", "limits"],
  "properties": {
    "schema": {"const": "qat.verification-receipt.v1"},
    "receipt_id": {"type": "string", "pattern": "^vr-[0-9A-HJKMNP-TV-Z]{26}$"},
    "issued_at": {"type": "string", "format": "date-time"},
    "issuer": {
      "type": "object",
      "additionalProperties": false,
      "required": ["kind"],
      "properties": {
        "kind": {"enum": ["ci-workflow", "local", "external-verifier"]},
        "repository": {"type": "string"},
        "workflow": {"type": "string"},
        "ref": {"type": "string"},
        "commit": {"type": "string", "pattern": "^[0-9a-f]{40}$"},
        "run_id": {"type": "string"},
        "run_attempt": {"type": "integer", "minimum": 1},
        "job": {"type": "string"},
        "oidc_claims_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
      }
    },
    "subject": {
      "type": "array", "minItems": 1, "maxItems": 1024,
      "items": {
        "type": "object",
        "required": ["name", "digest"],
        "properties": {
          "name": {"type": "string"},
          "digest": {
            "type": "object", "minProperties": 1,
            "properties": {
              "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
              "blake3": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
            },
            "additionalProperties": false
          }
        }
      }
    },
    "policy": {
      "type": "object",
      "required": ["uri", "sha256", "profile", "required_level"],
      "properties": {
        "uri": {"type": "string"},
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "profile": {"enum": ["pr", "main", "nightly", "release"]},
        "required_level": {"enum": ["L0", "L1", "L2", "L3", "L4"]}
      }
    },
    "environment": {"type": "object"},
    "producer": {
      "type": "object",
      "required": ["id", "version", "class", "status", "command", "outputs", "result", "assertions", "limitations"],
      "properties": {
        "id": {"type": "string", "pattern": "^[a-z0-9_.-]+$"},
        "version": {"type": "string"},
        "class": {"enum": ["deterministic", "seeded-deterministic", "stochastic-bounded", "advisory"]},
        "status": {"enum": ["pass", "fail", "not_run", "error"]},
        "command": {"type": "array", "items": {"type": "string"}},
        "started_at": {"type": "string", "format": "date-time"},
        "ended_at": {"type": "string", "format": "date-time"},
        "inputs": {"type": "array", "items": {"type": "object"}},
        "outputs": {
          "type": "array",
          "items": {
            "type": "object",
            "required": ["name", "sha256", "media_type"],
            "properties": {
              "name": {"type": "string"},
              "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
              "media_type": {"type": "string"},
              "size": {"type": "integer", "minimum": 0}
            }
          }
        },
        "result": {"type": "object"},
        "assertions": {
          "type": "array",
          "items": {
            "type": "object",
            "required": ["id", "kind", "path", "value", "holds"],
            "properties": {
              "id": {"type": "string"},
              "kind": {"enum": ["equals", "gte", "lte", "count_zero", "contains", "matches", "set_equals"]},
              "path": {"type": "string"},
              "value": {},
              "holds": {"type": "boolean"}
            }
          }
        },
        "replay": {"type": "object"},
        "limitations": {"type": "array", "items": {"type": "string"}}
      }
    },
    "claims": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["id", "text", "level", "assertions", "caveats"],
        "properties": {
          "id": {"type": "string", "pattern": "^QATREL-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{3}$"},
          "text": {"type": "string"},
          "level": {"enum": ["L0", "L1", "L2", "L3", "L4"]},
          "assertions": {
            "type": "array",
            "items": {
              "type": "object",
              "required": ["producer", "kind", "path", "value"],
              "properties": {
                "producer": {"type": "string"},
                "kind": {"enum": ["equals", "gte", "lte", "count_zero", "contains", "matches", "set_equals"]},
                "path": {"type": "string"},
                "value": {}
              }
            }
          },
          "caveats": {"type": "string"},
          "supersedes": {"type": ["string", "null"]}
        }
      }
    },
    "verdict": {
      "type": "object",
      "required": ["status", "failed_producers", "policy_violations", "required_missing"],
      "properties": {
        "status": {"enum": ["pass", "fail", "not_run"]},
        "failed_producers": {"type": "array", "items": {"type": "string"}},
        "policy_violations": {"type": "array", "items": {"type": "string"}},
        "required_missing": {"type": "array", "items": {"type": "string"}}
      }
    },
    "attestations": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["type"],
        "properties": {
          "type": {"enum": ["github-artifact-attestation", "qat-ed25519", "sigstore"]},
          "predicate_type": {"type": "string"},
          "bundle": {"type": "string"},
          "bundle_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
          "key_id": {"type": "string"},
          "signature": {"type": "string"}
        }
      }
    },
    "limits": {"type": "array", "items": {"type": "string"}}
  }
}
```

**Notes on the schema**

- The in-toto Statement wrapper is separate: `_type`, `subject`, `predicateType`, `predicate`. Its `subject` should mirror `predicate.subject` (same digests), so `actions/attest` can attest artifacts and receipt in one statement.
- `path` uses a small JSONPath subset (`result.failed`, `outputs[0].sha256`); the verifier must implement it unambiguously and be tested on malicious paths.
- `holds` is recomputed by the verifier; it must never be trusted from the receipt.
- Numeric-token/superlative checking belongs to the changelog verifier, not this schema; it scans `claims[].text` and rendered bullets.

---

## Appendix B — Changelog fragment, rendered entry, and evidence record

**Fragment:** `changes/20261226-evidence-engine.md`

```markdown
---
id: 20261226-evidence-engine
title: "Evidence-gated changelog"
kind: feat
scope: [qat-cli, qat-evidence-verify]
semver: minor
issues: [123]
narrative: false
claims:
  - id: QATREL-2026-12-26-001
    level: L1
    text: "`qat changelog verify` re-derives every numeric changelog claim from signed receipts; on the 36-vector conformance corpus all 36 verdicts matched across the Rust CLI, wasm and browser verifiers."
    producers: [conformance.differential]
    assertions:
      - {producer: conformance.differential, kind: equals, path: result.mismatches, value: 0}
      - {producer: conformance.differential, kind: equals, path: result.vectors, value: 36}
    caveats: "36 fixed vectors plus generated mutation cases; this is not a proof of verifier correctness."
    evidence_required: [conformance.differential, rust.tests.affected, changelog.verify]
  - id: QATREL-2026-12-26-002
    level: L1
    text: "The full workspace test run recorded 492 passed, 0 failed on Windows."
    producers: [rust.tests.full.windows]
    assertions:
      - {producer: rust.tests.full.windows, kind: equals, path: result.failed, value: 0}
      - {producer: rust.tests.full.windows, kind: equals, path: result.passed, value: 492}
    caveats: "Windows host only; one retry is disclosed in the receipt."
    evidence_required: [rust.tests.full.windows, rust.tests.full.linux]
not_claimed:
  - "No claim that the verifier is free of all parsing bugs; fuzzing continues nightly."
  - "No SLSA build level is claimed."
---

`qat changelog verify` refuses any numeric or superlative statement that is not backed by a re-derived receipt. The renderer is deterministic: fragments + receipts + policy reproduce the same changelog bytes on Windows and Linux.
```

**Rendered changelog section (new release only; target paths are illustrative):**

```markdown
## [2.6.0] - 2026-12-26

**The Evidence Engine release.** Every number below re-derives from a signed receipt; claims that could not be re-derived are listed under *Not claimed*.

- **Evidence-gated changelog** — `qat changelog verify` re-derives every numeric changelog claim from signed receipts; on the 36-vector conformance corpus all 36 verdicts matched across the Rust CLI, wasm and browser verifiers. Evidence: [QATREL-2026-12-26-001 · L1](docs/release-evidence/2.6.0/README.md#qatrel-2026-12-26-001) · [receipt](docs/release-evidence/2.6.0/receipts/conformance.differential.json) <!-- evidence: QATREL-2026-12-26-001 -->
- **Workspace tests** — the full workspace test run recorded 492 passed, 0 failed on Windows. Evidence: [QATREL-2026-12-26-002 · L1](docs/release-evidence/2.6.0/README.md#qatrel-2026-12-26-002) <!-- evidence: QATREL-2026-12-26-002 -->
- **Verification receipts** — every release artifact carries an in-toto verification receipt, attested with GitHub artifact attestations. Evidence: [QATREL-2026-12-26-003 · L1](docs/release-evidence/2.6.0/README.md#qatrel-2026-12-26-003)

### Not claimed in this release

- No claim that the verifier is free of all parsing bugs; fuzzing continues nightly.
- No SLSA build level is claimed.
- (Generated) `rust.kani.scope` was not_run on this platform; listed for transparency.
```

**`CHANGELOG.evidence.json` (excerpt):**

```json
{
  "schema": "qat.changelog-evidence.v1",
  "version": "2.6.0",
  "base": "v2.5.0",
  "commit": "9f1e2d3c4b5a69788796a5b4c3d2e1f0a1b2c3d4",
  "generated_at": "2026-12-26T19:05:00Z",
  "policy_sha256": "c0ffee0000000000000000000000000000000000000000000000000000000000",
  "fragments": [{"path": "changes/20261226-evidence-engine.md", "sha256": "5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b"}],
  "entries": [
    {
      "id": "20261226-evidence-engine",
      "title": "Evidence-gated changelog",
      "kind": "feat",
      "semver": "minor",
      "bullet_ids": ["QATREL-2026-12-26-001", "QATREL-2026-12-26-002"],
      "claims": [
        {
          "id": "QATREL-2026-12-26-001",
          "level": "L1",
          "receipt": {"path": "docs/release-evidence/2.6.0/receipts/conformance.differential.json", "sha256": "b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef012345"},
          "assertions_recomputed": true,
          "verified": true
        }
      ],
      "not_claimed": ["No claim that the verifier is free of all parsing bugs; fuzzing continues nightly.", "No SLSA build level is claimed."]
    }
  ],
  "rendered_changelog_sha256": "8f7e6d5c4b3a291807162534435261708192a3b4c5d6e7f8091a2b3c4d5e6f70",
  "signatures": [{"type": "qat-ed25519", "key_id": "release-evidence-2026", "signature": "ed25519:…"}]
}
```

**Renderer algorithm (precise):**

1. Load fragments added/changed between `base` tag and HEAD (`git diff --diff-filter=A --name-only base..HEAD -- changes/`); error if a fragment is deleted after release.
2. Parse and validate front matter; reject duplicate `id`; require `title`, `kind`, `scope`, `semver`, at least one claim or `narrative: true` with reviewer.
3. For each claim, resolve receipts from the REB manifest by producer and claim id; verify signatures/digests/subject; re-derive every assertion from raw outputs; fail on mismatch.
4. Run token scan on claim text and bullet text: numeric tokens must be covered by a claim assertion value (or recorded as derived by a named assertion function); superlative list must have level ≥L3 and human approval.
5. Check semver: run or read `cargo-semver-checks` receipt; compute required bump; compare with fragment `semver` and Cargo.toml; fail if mismatch.
6. Order: security fixes first, then feat, fix, perf, refactor, docs, chore; within kind by fragment id. Use release date from tag metadata (UTC). Render to a temporary string; compare with existing new section if present; if `--write`, replace only the new release section (append under the header; never touch older sections); run `check_public_tree` logic against base.
7. Write/verify `CHANGELOG.evidence.json`; optionally write `docs/release-evidence/<v>/README.md` claim table; sign manifest.
8. `qat changelog verify` repeats steps 1–6 read-only and byte-compares the rendered section with `CHANGELOG.md`; any difference is failure.

---

## Appendix C — Draft policy file

```toml
schema = "qat.verify-policy.v1"
policy_id = "qat-aegis-verify-2026-12"

[levels]
# Definitions are descriptive; the verifier enforces the numeric ordering.
L0 = "observation or hashed artifact only"
L1 = "measured on one recorded host; signed receipt; assertions re-derivable"
L2 = "L1 plus independent reproduction (or pre-registered baseline for comparisons)"
L3 = "kernel/model-checked property for a named scope, or independent reproduction + review"
L4 = "L3 plus external attestation/transparency log and independent verification/audit"

[defaults]
freshness_days = 30            # receipts older than this are stale for release
release_freshness_days = 7     # release gate re-runs anyway; stale = reject
require_pinned_keys = true     # release mode fails closed on unknown keys
allow_network = false          # verification is offline unless explicitly requested
max_retries_per_flaky_test = 1
fail_on_flaky_required_test = true

[producers."rust.tests.affected"]
class = "deterministic"
platforms = ["windows-x64", "linux-x64"]
reusable_on_pr = true
ttl_hours = 24

[producers."rust.tests.full"]
class = "deterministic"
platforms = ["windows-x64", "linux-x64"]
reusable_on_pr = false
required_for = ["main", "release"]

[producers."rust.semver"]
class = "deterministic"
platforms = ["linux-x64"]
command = ["cargo", "semver-checks", "--baseline-rev", "{base}", "--all-features"]
required_for = ["pr", "release"]

[producers."rust.kani.scope"]
class = "deterministic"
platforms = ["linux-x64"]
command = ["cargo", "kani", "-p", "qat-scope", "--harness", "check_target_no_panic", "--output-format", "terse"]
required_for = ["main", "release"]
required_on_paths = ["crates/qat-scope/**"]

[producers."rust.mutants.in-diff"]
class = "stochastic-bounded"
platforms = ["linux-x64"]
required_on_paths = ["crates/qat-scope/**", "crates/qat-brain/**", "crates/qat-ledger/**", "crates/qat-quorum/**"]
reusable_on_pr = false

[producers."rust.fuzz.campaign"]
class = "stochastic-bounded"
platforms = ["linux-x64"]
required_for = ["nightly"]
min_hours = 1

[producers."conformance.differential"]
class = "deterministic"
platforms = ["linux-x64"]
required_for = ["pr", "main", "release"]

[producers."changelog.verify"]
class = "deterministic"
platforms = ["windows-x64", "linux-x64"]
required_for = ["pr", "release"]

[gates.pr]
required = [
  "rust.fmt", "rust.tests.affected", "rust.semver", "rust.proptest.short",
  "supply.actions", "supply.advisories", "conformance.differential",
  "rust.fuzz.regression", "changelog.lint"
]
max_minutes = 15
receipt_signing = ["github-artifact-attestation", "qat-ed25519"]

[gates.main]
required = [
  "rust.tests.full.windows", "rust.tests.full.linux", "rust.kani.scope",
  "rust.kani.ledger", "rust.proptest", "rust.mutants.in-diff",
  "conformance.differential", "wargame.regression", "supply.audits", "supply.sbom"
]

[gates.nightly]
required = ["rust.fuzz.campaign", "rust.mutants.full", "spec.tla.quorum", "spec.alloy.ledger", "rust.miri.selected", "rust.coverage"]

[gates.release]
required = [
  "rust.tests.full.windows", "rust.tests.full.linux", "rust.kani.scope", "rust.kani.ledger",
  "rust.kani.quorum", "spec.tla.quorum", "conformance.differential", "wargame.regression",
  "rust.semver", "supply.advisories", "supply.audits", "supply.actions", "supply.sbom",
  "release.build", "release.attest", "changelog.verify"
]
require_independent_reproduction = true   # L2
require_attestation_bundles = true
allow_waivers = false
max_minutes = 90

[path_rules]
"crates/qat-scope/**" = ["rust.kani.scope", "rust.proptest.scope", "rust.fuzz.scope.regression", "rust.mutants.in-diff"]
"crates/qat-brain/**" = ["rust.kani.brain", "rust.proptest.brain", "rust.mutants.in-diff", "wargame.regression"]
"crates/qat-ledger/**" = ["rust.kani.ledger", "rust.proptest.ledger", "rust.mutants.in-diff"]
"crates/qat-quorum/**" = ["rust.kani.quorum", "spec.tla.quorum"]
"crates/qat-evidence-verify/**" = ["conformance.differential"]
"crates/qat-verify-wasm/**" = ["conformance.differential"]
"docs/verify.html" = ["conformance.differential"]
".github/workflows/**" = ["supply.actions"]
"action.yml" = ["supply.actions"]
"Cargo.toml" = ["rust.semver", "supply.advisories", "supply.sbom"]
"Cargo.lock" = ["supply.advisories", "supply.audits"]
"verify/policy/**" = ["approval.two-person"]
"verify/keys/**" = ["approval.two-person"]
"changes/**" = ["changelog.lint", "approval.two-person"]
```

**Approvals** are outside the TOML: enforced via CODEOWNERS + GitHub protected environments. The receipt records the approving reviewers/commit signers; the verifier checks them against policy.

---

## Appendix D — QAT-specific harness and property inventory (proposed; none of this exists yet)

> These are **candidate properties**, written to be provable/checkable with the recommended tools. Each must be turned into a reviewed specification before it becomes a claim. Paths refer to existing functions; no code changes are proposed here.

### D.1 Kani / proptest — trust spine

| ID | Target | Property (English) | Tool | Notes |
|---|---|---|---|---|
| P-SCOPE-1 | `qat_scope::target::parse_scope_target` | For every byte string up to N bytes, the function terminates without panic/overflow, returning `Ok` or `Err`; if `Ok`, the normalized target re-parses to the same normalized value (idempotence). | Kani + proptest | Model strings with bounded `Vec<u8>`/`String`; cover non-UTF-8 via bytes-level API if exposed; include Arabic, percent-encodings, mixed case, `..`, `%5c`, `\\` |
| P-SCOPE-2 | percent-decode pipeline (find the concrete helper in `target.rs`/`engine.rs`) | If decoding succeeds, the output contains no residual `%XX` sequence; applying decode again is a fixed point; over-long/ambiguous encodings fail closed. | Kani + proptest | Relates to v2.5.0 fixes ("encoded backslashes", "hidden targets", "one reading per call") |
| P-SCOPE-3 | `normalize_domain_value` / `normalize_domain_for_match` | Output is lowercase ASCII/punycode as specified; wildcard rules hold; a domain with a trailing dot / mixed case matches the same normalized target; no panic on arbitrary input. | Kani + proptest | Ensure no accidental "any host" on empty input |
| P-SCOPE-4 | `parse_cidr_value`, `normalize_process_value`, `normalize_sha256_value` | Parsed value round-trips to canonical form; invalid/ambiguous inputs rejected; prefix lengths within bounds; hash must be 64 hex; no panic. | proptest (+ Kani on bounded strings) | Include IPv4-mapped/numeric-IP edge cases |
| P-SCOPE-5 | scope decision engine (`engine.rs`) | Default-deny: an empty capability set allows nothing; expired token (`now >= expires_at`) denies; revoked token denies; signature/issuer mismatch denies; an allowed target is inside the granted target set (CIDR/domain/process/hash) under the specified match semantics. | Kani (symbolic token fields, bounded time) + proptest | Need injectable clock to avoid wall-clock nondeterminism; state exact matcher semantics |
| P-BRAIN-1 | `qat_brain::decide` / `decide_json` | Total on arbitrary JSON; deterministic; deny includes at least one reason; allow implies no deny condition; `decision_hash` stable for equal canonical inputs. | Kani (bounded `DecisionRequest`) + proptest | Avoid claiming semantic correctness of the policy itself; this is totality/determinism/consistency |
| P-BRAIN-2 | `canonical_json` (qat-brain) | For a restricted JSON grammar (no floats? define), canonicalization is injective on semantic values and stable; equal values produce identical bytes; output parses to an equal value. | Kani (bounded depth) + proptest | Crucial for `decision_preimage`; test against JCS vectors if interop is intended |
| P-LEDGER-1 | `qat_ledger::canonical::record_preimage` | Deterministic; changing any field of the record changes the preimage (for a defined field set); preimage is stable across runs/platforms. | proptest + Kani (bounded record) | Verify the exact serialization/ordering |
| P-LEDGER-2 | `encode_record_body` / `decode_record_body` | `decode(encode(b)) == b` for all representable bodies within bounds; malformed bytes are rejected without panic; no trailing-byte acceptance unless specified. | Kani + proptest | rkyv/canonical details matter; test versioned body tags |
| P-LEDGER-3 | `SijillBundle::verify` / `verify_sijill_json` | Exported proof verifies; flipping any covered byte/field (record, head, hash, signature) is rejected; a proof with a different embedded key verifies only under that key unless pinned; verifier is deterministic; malformed JSON never panics. | proptest + targeted Kani harnesses (mutation classes) | Full universal proof of Ed25519 correctness is out of scope; these are structural/verification-logic properties |
| P-LEDGER-4 | Merkle/anchor projection (`qat-ledger` anchor logic) | For any record list, anchor projection is deterministic and equal across independent implementations/records; re-verifying the same proof is idempotent. | proptest + differential (CLI/wasm/JS) | Cross-implementation comparison is the stronger test |
| P-QUORUM-1 | `qat_quorum::verify_quorum` | Below threshold/weight ⇒ reject; at/above threshold with distinct valid signers ⇒ accept subject to policy; duplicate signer cannot count twice; expired/revoked/wrong-issuer attestation cannot count; weight arithmetic cannot overflow and uses the documented rounding/threshold rule. | Kani (bounded set sizes, symbolic weights/thresholds) + proptest | Excellent Kani target: small pure logic; exact policy semantics must be specified |
| P-QUORUM-2 | `verify_attestation_signature`, `attestation_signing_bytes` | Signing bytes are deterministic; a signature verifies only for the exact payload/key; bit-flipped signatures fail. | proptest + known-answer vectors | Crypto correctness rests on ed25519-dalek, not a QAT proof; do not overclaim |
| P-TTL-1 | `qat_scope::ttl::parse_ttl` and expiry arithmetic | Valid TTLs yield `expires_at > now`; overflow is rejected or saturating per spec; round-trip between formatted and parsed TTLs; zero/negative rejected. | Kani + proptest | Include boundary TTLs |
| P-CONF-1 | conformance/differential harness | For every vector and generated mutation, Rust CLI, wasm and JS agree on accept/reject, head, bundle hash, and (where defined) reason. | differential driver | Cedar-style release gate |
| P-JSONRPC-1 | MCP proxy JSON-RPC parser | Duplicate keys and case-variant member names are refused; max depth 64 is enforced without stack overflow; unknown fields with second targets are denied; ordinary text passes; decision is deterministic. | Kani (depth/size bounds) + fuzz (Linux) | Directly maps to v2.5.0 security fixes; fuzz for resource exhaustion |

### D.2 Protocol models (TLA+ / Alloy)

| Model | Invariants to check | Bound | Conformance to code |
|---|---|---|---|
| `Quorum.tla` | Agreement: no two conflicting decisions are certified unless the policy's quorum intersection assumptions are violated; threshold/weight math; no double counting; no decision without required signatures; revocation/expiry prevents certification. Liveness only if explicitly assumed (synchrony/quorum availability). | N=3/5 replicas, small weights/thresholds, 2–3 decisions, bounded rounds | Map each action to `verify_quorum` tests; use `demo_policy`, `demo_decision`, `demo_certificate` vectors to compare hashes/outcomes; record a trace-conformance note |
| `Escrow.tla` | Type/state safety: locked → released or revoked or expired only under policy; never released after revoked/expired; release requires offline proof verify + bound proof head; rollback (proof head lower than bound) refused; revocation is permanent; idempotent check; policy digest bound. | 2–3 escrows, 2–3 checks, one rollback scenario | Map actions to `qat escrow lock/check/revoke/status` tests; recorded demo/escrow fixtures; include `--expected-proof-head` and `--require-zero-denied-calls` semantics |
| `Ledger.als` (Alloy) | Acyclic parent DAG; unique anchor/head; every node reachable from an anchor under defined rules; no duplicate IDs; sequence monotonicity per ledger; edge relation acyclic (if DAG). | Small graphs (≤5 nodes/edges) | Compare with `qat ledger` tests/recorded runs; Alloy only proves structural properties of the model |
| `Scope.als` (Alloy) | Capability matching relation: default-deny; no allow outside target set; revocation/expiry dominance; specificity/overlap behavior as specified. | 2–3 tokens, 2–3 targets | Compare with decision matrix vectors (QB-03 / wargame) |

**Model honesty:** TLA+/Alloy models are *models*. Each model needs a `specs/CONFORMANCE.md` mapping variables/actions to code and recorded vectors; CI should fail if the mapping references missing files/tests (a lightweight "model drift" check).

### D.3 Exact first Kani batch (suggested order, lowest risk first)

1. `parse_ttl` / expiry arithmetic (small, bounded integers; proves overflow/panic-freedom).
2. `qat_quorum::verify_quorum` (pure threshold logic; high release-gate relevance).
3. `parse_scope_target` no-panic + idempotence (bounded strings).
4. `qat_ledger::record_preimage` determinism + `encode/decode` round-trip (bounded bodies).
5. `qat_brain::decide` totality/determinism.
6. Sijill verification structural properties (mutation classes).
7. Scope engine default-deny/expiry/revocation (introduce injectable time if needed).

**First proptest batch:** canonical JSON uniqueness; percent-decode fixed point; domain/case/Arabic normalization parity with test vectors; target matching symmetry/antisymmetry as specified; ledger DAG construction (if generator exists); TTL round-trip.

**First fuzz batch:** `mcp_jsonrpc`, `scope_target`, `proof_bundle`, `canonical_json`; all in Linux CI; corpus checked in or cached with digest; tmin crashes into corpus; each crash becomes a regression input + a proptest case.

**First mutation batch:** `qat-scope`, `qat-quorum`, `qat-ledger::canonical` and `codec`; in-diff on PRs; nightly full for those crates; publish baseline mutation score; gate on no-new-MISSED in changed lines.

---

## Final note

The decisive move is not a new verifier, a new proof assistant, or an AI agent. It is to make QAT's existing claim discipline *executable*: every release claim carries a receipt, every receipt re-derives, every changelog number cites a verified assertion, and every passing gate names the property, the bounds, the platform, and what was not checked. QAT is unusually well positioned to do this because it already believes the hard part — "a number is a claim only when the claim register carries it and a receipt exists". This memo proposes turning that sentence into the release process.

*End of memo.*
