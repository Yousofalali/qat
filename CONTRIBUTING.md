# Contributing to QAT

**QAT (قَطّ) · Agent Flight Recorder · v2.3.0**

Thanks for reading. QAT is small on purpose: a local, open **Agent Flight Recorder**
— a signed scope that bounds what an agent may touch, a tamper-evident ledger of
what it actually did, and a portable `.qat-proof` anyone can check offline.
Contributions that make the evidence **more checkable, more honest or more
reproducible** are the ones we want most. So are corrections: if a claim outruns
its evidence, tell us.

**Quick links**

- [Code of conduct](CODE_OF_CONDUCT.md) · [Security disclosure](SECURITY.md) · [Governance](GOVERNANCE.md)
- [Good first issues](https://github.com/Yousofalali/qat/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) · [Call for review — issue #1](https://github.com/Yousofalali/qat/issues/1)
- [Labels](docs/LABELS.md) · [Glossary](docs/GLOSSARY.md) · [Problem → solution map](docs/PROBLEM_SOLUTIONS.md)
- [Claim policy](docs/CLAIMS.md) · [Threat model](docs/THREAT_MODEL.md) · [Architecture](docs/ARCHITECTURE.md)
- [Command reference](docs/COMMANDS.md) · [Quickstart](docs/QUICKSTART.md) · [Glossary of project docs](README.md#docs-map)

---

## 1. Good first issues — start here

These are scoped, real, and ready to take. Comment on the issue (or open a draft
PR) saying which one you want. If you are unsure where you fit, read the
[contribution map in the README](README.md#contribution-map) and open an issue
with what you can do.

| Issue | On-ramp | Good for |
|---|---|---|
| [#1](https://github.com/Yousofalali/qat/issues/1) | **Call for review** — read the proof/claims and tell us where they overreach | reviewers, sceptics |
| [#2](https://github.com/Yousofalali/qat/issues/2) | **Tampered-signature vector** — add a conformance vector for a signature tamper | Rust, proof format, testing |
| [#3](https://github.com/Yousofalali/qat/issues/3) | **Arabic PRIVACY translation** — translate `docs/PRIVACY.md` with a native-speaker review | Arabic + English, privacy |
| [#4](https://github.com/Yousofalali/qat/issues/4) | **Registry manifest** — MCP/registry discovery metadata that matches the shipped surface | metadata, JSON, distribution |
| [#5](https://github.com/Yousofalali/qat/issues/5) | **GLOSSARY** — one clear definition and a resolving link per QAT term | docs, technical writing |
| [#6](https://github.com/Yousofalali/qat/issues/6) | **PROBLEM_SOLUTIONS** — question → answer → command → artefact map | docs, product, security |
| [#7](https://github.com/Yousofalali/qat/issues/7) | **ProofBench entry** — run a harness and submit a reproducible entry | benchmarks, agent harnesses |

Also useful at any time: a second independent verifier (Python/Go/JS), a new
adversarial test for scope/TTL/revocation/proof canonicalisation, a reproducible
benchmark run on another host, an Arabic docs/UI correction, or a broken link.

Label meanings — `good first issue`, `help wanted`, `vector`, `conformance`,
`docs`, `spec`, `arabic` — are defined in [docs/LABELS.md](docs/LABELS.md).

## 2. The rules that are not negotiable

1. **Evidence or it is not a claim.** A behavioural claim needs a command, its
   exit code, the output or log path, the commit and the UTC date. If it is not
   measured, write "not measured" or leave it out. No invented numbers, no
   unmeasured superlatives, no "#1", "unhackable", "production-ready",
   "zero-trust", "secure" or "air-gapped".
2. **No copied upstream code.** QAT is clean-room. Do not paste source, tests,
   fixtures, models, fonts, images or playbooks from another project. Read
   [docs/PROVENANCE.md](docs/PROVENANCE.md) and
   [docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md) before adding or
   adapting code. New dependencies need a licence review.
3. **Respect the licence boundary.** QAT's original code is Apache-2.0. The one
   GPL-2.0-only carve-out is the eBPF program
   (`crates/qat-ring0-ebpf/bpf/qat_lsm.bpf.c` and the eBPF source emitted by
   `codegen.rs`); it must remain a separate, kernel-loaded artifact and must not
   be linked into Apache-2.0 binaries. Do not add AGPL/GPL/noncommercial code
   anywhere else. Record new third-party components in
   [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (ask first if unsure).
4. **No abuse surface, no default offence.** Do not add attack defaults, C2,
   exploit generation, credential attacks, public targets or unrequested
   dual-use features. Active operations must be scope-gated through
   `runtime.authorize(...)`.
5. **No secrets, personal data or real targets.** Not in code, tests, fixtures,
   issues, logs or proofs. Bench data is synthetic (RFC 5737 addresses, RFC 2606
   names). A proof is plaintext; never paste a real credential into one.
6. **Do not edit a published proof, benchmark run or claim.** A correction is a
   new run directory or a dated correction note — never a silent edit. Never
   change a golden to make a test pass.
7. **Say what it does not do.** New limits belong in the docs and
   [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), not in a footnote.

## 3. Set up

Reference toolchain (Windows 11 x64, 2026-12-20): Rust **1.100.1** (workspace
`rust-version = 1.92`), Cargo 1.100.1, Visual Studio Build Tools 2022 (MSVC),
Python 3.13+, Node 24 (wasm smoke + conformance), Flutter **3.50.3** / Dart
3.14.3 for the HUD, and the `wasm32-wasip2` target.

```powershell
git clone https://github.com/Yousofalali/qat
cd qat

# core
cargo build -p qat-cli
cargo check --workspace
cargo test --workspace

# HUD (optional)
cd app
flutter analyze
flutter test
flutter build windows --release
cd ..
```

Notes:

- `rustup target add wasm32-wasip2` is needed for `qat-rsi` tests and for a green
  `qat doctor`. A cold build is longer than the incremental one.
- Benchmark runs need a built CLI (`target\debug\qat.exe` or
  `target\release\qat.exe`, or `QAT_BIN`).
- Keep `QAT_HOME` away from the agent you are recording — it contains signing
  keys. Use an isolated `$env:TEMP\qat-...` home for every experiment.
- Do not commit `target/`, `app/build/`, `dist/`, `.state/build/`, `*.db`, `.env`,
  local keys, or unrelated `.state/` working files.

## 4. Tests and gates

Run the gates that apply; paste the command, exit code and (if relevant) log path
in the PR. Do **not** copy pass counts from another host or another run — report
exactly what your run printed. CI runs the same commands.

```powershell
# always (Rust changes)
cargo fmt --all -- --check
cargo check --workspace
cargo test --workspace

# claims register: run from python/ so the package resolves
cd python
uv run python -m qat_bench claims check
uv run python -m qat_bench lock check     # if bench fixtures/suite changed
cd ..

# wasm smoke: the shipped qat_verify.wasm through the same WASI shim the browser uses
node crates/qat-verify-wasm/scripts/headless_smoke.cjs

# verifier conformance suite (optional, Python 3.9+ and Node 18+, no Rust needed)
python standards/conformance/conformance.py

# HUD changes
cd app; flutter analyze; flutter test; cd ..

# dependency changes
cargo audit --file Cargo.lock
```

- **Docs-only PR:** `cargo fmt/test` is not required; say so. Do run a relative-link
  check and parse every YAML/JSON you touched.
- **Claims/bench changes:** read [docs/CLAIMS.md](docs/CLAIMS.md). Never edit a
  published run; bump `suite_version`, re-lock fixtures, record a new run, and
  update `claims/CLAIMS.json` with assertions `claims check` can re-derive.
- **Wasm/verifier changes** must also keep the conformance suite and the
  conformance report in sync.
- The wasm smoke writes its summary to
  `.state/evidence/verify-wasm-headless-summary.json`; that local evidence path
  is not committed.

## 5. Issue standards

- Use the forms: [bug report](https://github.com/Yousofalali/qat/issues/new?template=bug_report.yml),
  [feature request](https://github.com/Yousofalali/qat/issues/new?template=feature_request.yml),
  [conformance vector](https://github.com/Yousofalali/qat/issues/new?template=conformance_vector.yml).
  For a claim that a log does not support, use the existing claim-correction
  template. Do not open a blank issue.
- One problem per issue. Give the exact commands, version/commit, platform,
  expected vs actual, and the smallest evidence you can share.
- Redact secrets, keys, tokens, personal data and real target details. For a
  proof, share the hash or a minimal synthetic fixture rather than a real bundle.
- **Security vulnerabilities go through [SECURITY.md](SECURITY.md) only** —
  private vulnerability reporting, never a public issue or PR.
- A feature request should say what the thing does **not** do and how it could be
  tested. "Not measured" is an acceptable answer.
- Good first issues are scoped and unowned; comment before starting so we do not
  duplicate work. Stale or resolved issues are closed with a reason.

## 6. Pull-request standards

- One logical change per PR. Link the issue (`Closes #N` or `Refs #N`), then
  complete the [pull request template](.github/pull_request_template.md).
- Explain **what**, **why**, **how you tested it**, and **what you did not
  test**. Include the commands and output (or log path) for the gates.
- Write the test that would fail without your change. Prefer a deterministic
  integration test over a comment. If behaviour cannot be tested here, say so.
- Keep generated files out unless they are the artefact under review.
- Screenshots are not evidence; a command is. For UI changes, attach a capture
  with no personal data, but do not claim behaviour the test does not check.
- AI-assisted contributions are welcome if you have run the result, understand
  it and can defend the evidence. Do not paste unreviewed generated code.
- Match the existing Rust style; `#![forbid(unsafe_code)]` in core crates stays.
  No `todo!()`, `unimplemented!()`, fake test assertions or placeholder output.
  A typed error is better than an invented transcript or a green lie.
- Review is best-effort by maintainers. We may ask for a narrower claim, a test,
  or a rebased branch. A rejected PR gets a reason.

## 7. Claim rules and the evidence register

The **claim and evidence register** is the machine-readable
[claims/CLAIMS.json](claims/CLAIMS.json) plus its human view
[docs/CLAIMS.md](docs/CLAIMS.md). It is the single source of truth for what QAT
publicly claims, and it links every registered claim to the recorded run,
command and artefact that supports it; only evidence-backed L0/L1 claims are
registered. `python -m qat_bench claims check` re-derives each assertion from the
recorded run and re-hashes the evidence.

- **Evidence line format:** command · exit code · log/run path · commit · UTC date.
  Save new logs under `.state/evidence/<name>.log` when a doc cites them; do not
  commit unrelated logs or secrets.
- **Unmeasured = not claimed.** Use "not measured", "not run", "BLOCKED" for
  anything you did not execute. Do not upgrade a preview into a shipped claim.
- **Never edit a published proof, benchmark run or registered claim.** A
  correction is a new dated note or a new run (`suite_version`, re-lock, new
  `<run-id>`), with failures included.
- **Claim levels and limits:** see [docs/CLAIMS.md](docs/CLAIMS.md). Every claim
  carries its caveats (host, n, profile, what was not compared). No baseline
  means no comparative or superlative claim.
- **Docs claims are checked too:** `claims check` scans docs for unregistered
  numbers; use `<!-- claims:ignore -->` only for non-claims such as version
  strings or upstream facts.

## 8. Security disclosure

Read [SECURITY.md](SECURITY.md) before testing. In short:

- Report vulnerabilities in QAT **privately** through GitHub's private
  vulnerability reporting:
  <https://github.com/Yousofalali/qat/security/advisories/new>. Do not open a
  public issue, discussion or PR for a live exploit.
- **There is no security email address.** If private reporting is unavailable,
  open a minimal public issue asking for a private channel and include no
  details.
- Include version/commit, impact, the threat-model assumption broken, a
  reproduction, and redacted logs.
- There is no SLA and no bug bounty. We aim to acknowledge within 3 working
  days and default to coordinated disclosure 90 days after acknowledgement, or
  sooner by agreement.
- Only test QAT code and systems you own or are authorised to test. Do not test
  third parties. Safe-harbour terms and the in/out-of-scope list are in
  [SECURITY.md](SECURITY.md).
- A finding produced by an agent run under QAT is not your disclosure authority
  or legal advice; follow coordinated disclosure for the affected vendor.

## 9. Conduct

Participation in every QAT space (issues, PRs, discussions, reviews) is covered
by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), adapted from Contributor Covenant
2.1. Report conduct concerns privately as described there — never in a public
issue.

## 10. DCO sign-off and licence

- Code contributions are accepted under **Apache-2.0**, inbound = outbound. There
  is **no CLA**.
- Every commit must carry a [Developer Certificate of Origin 1.1](https://developercertificate.org/)
  sign-off: commit with `git commit -s`, which appends
  `Signed-off-by: Your Name <you@example.com>` (use an identity you can be
  contacted at; a GitHub noreply address is fine). By signing off you certify the
  DCO terms. If you cannot sign off, say so in the PR before review.
- Brand assets in `assets/brand/` are © 2026 Yousof Al-Ali Al-Malkawi and are not covered
  by the Apache-2.0 code licence. The eBPF carve-out stays GPL-2.0-only.
- No new dependency, snippet or asset without its origin, licence and obligation
  recorded — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md),
  [CREDITS.md](CREDITS.md) and [docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md).
- Do not imply endorsement by an upstream project, maintainer, employer or
  customer.

## 11. Where help matters most

| Area | Where | What "good" looks like |
|---|---|---|
| Independent proof verifier | new code + [docs/QAT_PROOF_SPEC.md](docs/QAT_PROOF_SPEC.md) | a second implementation that accepts clean proofs and rejects tampered ones without importing the Rust verifier |
| Adversarial tests / vectors | `crates/qat-scope/tests`, `crates/qat-ledger/tests`, `standards/conformance/` | a new boundary case, a clean accept and a tampered reject, with the spec section it tests |
| Linux runner / QB-07 | CI, a Linux VM with BPF-LSM | an honest `-EPERM` result or "still blocked" — never a Windows proxy for Linux |
| Reproducible benchmark runs | `bench/qat-bench-v0`, `bench/proofbench` | a new `<run-id>` on another host, same suite and lock, failures included |
| Arabic docs / UI / translation review | `README.md`, `docs/`, `app/` | careful translation, RTL review, no machine-translated legal/safety text |
| Docs, glossary, links | `docs/` | a tested statement, a missing limit, a fixed link |
| MCP / agent mediation | `crates/qat-cli`, `mcp/` | honest tests for existing behaviour; default-deny and scope-gating intact |
| QA / bug reports | issues | minimal reproduction, expected vs actual, environment, log/command |

Thanks for helping make agent actions checkable.
