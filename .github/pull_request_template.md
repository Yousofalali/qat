## What and why

<!-- One or two sentences. Link the issue: Closes #N (or "Refs #N"). -->

Closes #

## Type

- [ ] Bug fix
- [ ] Conformance vector / test
- [ ] Documentation or translation
- [ ] Benchmark / evidence / claim-register change
- [ ] Feature (link the accepted issue or roadmap item)
- [ ] Maintenance, CI or dependency update

## Evidence (required)

A number without a command, exit code, log path, commit and UTC date is not a claim.

- Commands run + exit codes:
- Log / run directory / artefact path:
- Commit + UTC date:
- What was **not** tested, and what remains **not claimed**:

## Claim impact

- [ ] None — docs/test only, no claim changed
- [ ] Updates existing claim: QATT-____ (cite `claims/CLAIMS.json`; `python -m qat_bench claims check` passes)
- [ ] Proposes a new claim (include falsifier, evidence class and limits)

- [ ] Published proofs, benchmark runs and claims are untouched (a correction is a new run, never an edit)
- [ ] No fabricated numbers; projections and unmeasured items are labelled as such
- [ ] Relative links checked; any YAML/JSON/XML touched parses

## Gates

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo test` for the affected crates (or `cargo test --workspace`; docs-only: say so)
- [ ] `python -m qat_bench claims check` (run from `python/`; also `lock check` if fixtures/suite changed)
- [ ] Wasm smoke: `node crates/qat-verify-wasm/scripts/headless_smoke.cjs` (if verifier/ledger/proof changed)
- [ ] `flutter analyze` / `flutter test` (if `app/` or `qat-ffi` changed)
- [ ] `cargo audit` and licence/provenance review (if dependencies changed)

## Safety, licence, conduct

- [ ] No secrets, tokens, real target data, personal data or `QAT_HOME` keys in code, tests, issues or proofs
- [ ] No internal working files: `.state/orchestrator`, `RESUME.md`, build output or user data
- [ ] Apache-2.0 inbound = outbound; no copied upstream code; eBPF carve-out untouched
- [ ] Defaults remain default-deny; no offensive defaults or unrequested dual-use surface
- [ ] I agree to the [Code of Conduct](../CODE_OF_CONDUCT.md)
- [ ] Every commit carries a DCO 1.1 sign-off (`git commit -s`; see [CONTRIBUTING.md](../CONTRIBUTING.md))

## Notes for reviewers

<!-- Trade-offs, follow-ups, open questions. Keep not-yet work out of the claim surface. -->
