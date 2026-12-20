# Contributing to QAT

**QAT (قَطّ) · Agent Flight Recorder · v1.0.0 · 2026-12-20**

Thanks for reading. QAT is small on purpose: an open, local Agent Flight Recorder
with a signed proof anyone can check offline. Contributions that make the evidence
**more checkable, more honest or more reproducible** are the ones we want most.

- Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Security reports: [SECURITY.md](SECURITY.md) — never a public issue
- Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- What is measured vs preview: [README.md](README.md) · [docs/BENCHMARKS.md](docs/BENCHMARKS.md)
- Claim policy: [docs/CLAIMS.md](docs/CLAIMS.md)

---

## 1. The rules that are not negotiable

1. **Evidence or it is not a claim.** A behavioural claim needs a command, its exit
   code, the output or log path, the commit and the UTC date. If it is not measured,
   write "not measured" or leave it out. No invented numbers, no unmeasured
   superlatives, no "#1", "unhackable", "production-ready", "zero-trust", "secure",
   "air-gapped".
2. **No copied upstream code.** QAT is clean-room. Do not paste source, tests,
   fixtures, models, fonts, images or playbooks from another project. Read
   [docs/PROVENANCE.md](docs/PROVENANCE.md) and [docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md)
   before adding or adapting code. New dependencies need a licence review.
3. **Respect the licence boundary.** QAT's original code is Apache-2.0. The one
   GPL-2.0-only carve-out is the eBPF program
   (`crates/qat-ring0-ebpf/bpf/qat_lsm.bpf.c` and the eBPF source emitted by
   `codegen.rs`); it must remain a separate, kernel-loaded artifact and must not be
   linked into Apache-2.0 binaries. Do not add AGPL/GPL/noncommercial code anywhere
   else. Record new third-party components in `THIRD_PARTY_NOTICES.md` (ask first if
   you are unsure).
4. **No abuse surface, no default offence.** Do not add attack defaults, C2, exploit
   generation, credential attacks, public targets or unrequested dual-use features.
   Active operations must be scope-gated through `runtime.authorize(...)`.
5. **No secrets, personal data or real targets.** Not in code, tests, fixtures,
   issues, logs or proofs. Bench data is synthetic (RFC 5737 addresses, RFC 2606
   names). A proof is plaintext; never paste a real credential into one.
6. **Do not edit a published proof, benchmark run or claim.** A correction is a new
   run directory or a dated correction note — never a silent edit. Never change a
   golden to make a test pass.
7. **Say what it does not do.** New limits belong in the docs and
   [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), not in a footnote.

## 2. Where your help matters most

| Area | Where | What "good" looks like |
|---|---|---|
| **Independent proof verifier** | new code + `docs/QAT_PROOF_SPEC.md` | A second implementation (Python, Go, JS…) that accepts the recorded clean proof and rejects the recorded tampered proof, without importing QAT's Rust verifier |
| **Adversarial tests** | `crates/qat-scope/tests`, `crates/qat-ledger/tests`, `bench/qat-bench-v0` | New boundary cases for scope matching, TTL, revocation, proof canonicalisation/tampering; pre-registered as new benchmark cards or suite versions |
| **Linux runner / QB-07** | CI, a dedicated Linux VM with BPF-LSM | Run `qat-ring0` on a real Linux host; report `-EPERM` results honestly; close QB-07 or keep it blocked |
| **Reproducible benchmark runs** | `bench/results/qat-bench-v0/` | New `<run-id>` on another host, with the same suite and lock; failures included |
| **Arabic docs / UI copy** | `README.md`, `docs/`, `app/` | Careful Arabic translations or corrections; RTL review; no machine-translated marketing |
| **Docs and gaps** | `docs/` | Turn a vague claim into a tested statement; add a missing limit; fix a broken link |
| **CLI ergonomics** | `crates/qat-cli` | Safer defaults, better errors, no new unverified claims |
| **QAT Labs Preview** | `crates/qat-{re,forge,strike,ring0,rsi,hud}` | Honest tests for existing behaviour; keep provenance and scope-gating intact |
| **QA / bug reports** | issues | Minimal reproduction, expected vs actual, environment, log/command |

"Good first issues" are whatever matches the list above; there is no maintained label
yet. Open an issue (or a draft PR) saying what you want to take.

## 3. Set up

Reference toolchain (Windows 11 x64, 2026-12-20): Rust **1.100.1** (workspace
`rust-version = 1.92`), Cargo 1.100.1, Visual Studio Build Tools 2022 (MSVC), Python
3.13+, Flutter **3.50.3** / Dart 3.14.3 for the HUD, `wasm32-wasip2` target,
`flutter_rust_bridge_codegen` 2.13.0. Node 24 is optional (Frida JS syntax check).

```powershell
git clone https://github.com/Yousofalali/qat
cd qat

# core
cargo build -p qat-cli
cargo check --workspace
cargo test --workspace        # 492 passed, 0 failed on the reference host (2026-12-20)

# HUD (optional)
cd app
flutter analyze               # No issues found
flutter test                  # 68 passed
flutter build windows --release
cd ..

# benchmark harness (from python/)
python -m qat_bench lock check
python -m qat_bench claims check
```

The workspace test run passed on 2026-12-20; a cold build is longer. The
`wasm32-wasip2` target is needed for `qat-rsi` tests and for a green `qat doctor`.
Benchmark runs need a built CLI (`target\debug\qat.exe` or `target\release\qat.exe`,
or `QAT_BIN`).

## 4. Making a change

1. **Open an issue first** for anything non-trivial (new dependency, new command,
   schema/proof change, benchmark change, new engine hook). Small docs/test fixes can
   go straight to a PR.
2. **Keep the claim surface separate from preview.** If it is not part of the v1.0.0
   trust spine, label it QAT Labs Preview and do not imply it is benchmarked or
   shipped.
3. **Write the test that would fail without your change.** Prefer a deterministic
   integration test over a comment. For behaviour that cannot be tested here, say so.
4. **Run the gates** that apply, and paste them in the PR:
   - `cargo fmt --check` (a `rustfmt.toml` is at the root);
   - `cargo test --workspace` (or the affected crates);
   - `cargo check --workspace`;
   - `flutter analyze` / `flutter test` if `app/` changed;
   - `python -m qat_bench lock check` / `claims check` if bench or claims changed;
   - `cargo audit` if dependencies changed (record the advisory snapshot; do not
     claim "clean" without the log).
5. **Add the evidence line** to docs where you add a claim: command, exit code / key
   output, log path (`.state/evidence/<name>.log`), commit, UTC date. Where a doc
   cites a `.state/evidence/*.log` gate, save the log there and mention it in the PR.
   (These log files are local build-host artefacts and currently match the `*.log`
   ignore rule; do not commit unrelated logs or secrets.)
6. **Update the docs** — especially [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and
   the README "honest limits" if the change affects a limit, and
   [docs/OWASP_MAPPING.md](docs/OWASP_MAPPING.md) if a control/test changes.
7. **Benchmark/claim changes:** never edit a published run; bump
   `suite_version`, re-lock fixtures (`python -m qat_bench lock check`), record a new
   run `<run-id>`, and update `claims/CLAIMS.json` with assertions that
   `claims check` can re-derive. Read [docs/CLAIMS.md](docs/CLAIMS.md) first.
8. **Sign-off:** code contributions are accepted under Apache-2.0; **no CLA**. Please
   add a Developer Certificate of Origin sign-off (`git commit -s`, DCO 1.1:
   <https://developercertificate.org/>). If you cannot sign off, say so in the PR.

### Commit and PR shape

- One logical change per PR. Explain **what**, **why**, **how you tested it**, and
  **what you did not test**.
- Include the commands and output (or log path) for the gates. Screenshots are not
  evidence; a command is.
- Keep generated files out unless they are the artifact under review. Do not commit
  `target/`, `app/build/`, `dist/`, `.state/build/`, `*.db`, `.env` or keys.
- The pull request template (when present) will prompt for the above; if it is
  missing, put a short **Evidence** section in the PR body.
- Review is best-effort by maintainers. We may ask for a narrower claim, a test, or a
  rebased branch. A rejected PR gets a reason.

## 5. Style and scope

- Match the existing Rust style; run `cargo fmt`. Prefer clear types and explicit
  errors over clever code. `#![forbid(unsafe_code)]` is used in the core crates; keep
  it that way unless there is a reviewed reason.
- No `todo!()`, `unimplemented!()`, fake test assertions, stub handlers or placeholder
  output. If something cannot be done, return a typed error and say so.
- Errors should be honest: `ModelUnavailable` beats an invented transcript; a failed
  check beats a green lie.
- Defaults are conservative: no network, no telemetry, no silent fallback, no
  wildcard grant unless the operator asked for it.
- Prefer "preview"/"not implemented" over an ambitious stub.
- English is the source language; Arabic docs and UI copy are welcome (and read by
  native speakers before merge). Do not machine-translate legal or safety statements
  without review.
- AI-assisted contributions are welcome if you have run the result, understand it,
  and can defend the evidence. Do not paste unreviewed generated code.

## 6. Security and conduct

- Report vulnerabilities privately through [SECURITY.md](SECURITY.md); do not open a
  public issue with an exploit. Do not test third-party systems.
- Be decent. [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) applies to every project space.
- If a finding involves another vendor, follow coordinated disclosure. QAT is not
  your disclosure authority or legal adviser.

## 7. Licensing and provenance

- By contributing, you agree your contribution is licensed under **Apache-2.0**
  (inbound = outbound), unless a file explicitly says otherwise (the eBPF carve-out
  stays GPL-2.0-only; the brand artwork is separate).
- No new dependency, copied snippet or asset without recording its origin, licence
  and obligation (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
  [docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md)). A file-level provenance
  row beats a promise.
- Do not imply endorsement by an upstream project, maintainer, employer or customer.
- "Clean-room" is an engineering declaration; keep it true: write it yourself from
  behaviour/interface notes, not from upstream source.

Thanks for helping make agent actions checkable.
