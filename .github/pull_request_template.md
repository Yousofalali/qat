## Summary

<!-- What changes, and why? Link the issue or roadmap item. -->

Closes #

## Type of change

- [ ] Bug fix
- [ ] Documentation
- [ ] Capability from [docs/ROADMAP.md](../docs/ROADMAP.md) (state the item)
- [ ] Benchmark, evidence or claim-register change
- [ ] Brand / design (brand assets are not Apache-2.0)
- [ ] Maintenance, CI or dependency update

## Evidence and claim impact (required)

- Commands run and exit codes:
- Logs / run directory / artefacts (paths):
- Public claim impact: [ ] none · [ ] updates existing QATT-____ · [ ] proposes a new claim
- Claim level requested (L0–L4) and why:
- What would falsify it, and what remains **not claimed**:
- Published benchmark runs untouched? (never edit a published run)
- Not-yet items remain labelled **NOT BUILT · NOT CLAIMED**?

> A number without a command, exit code, log path and UTC date is not a claim.
> See [docs/CLAIMS.md](../docs/CLAIMS.md) and [GOVERNANCE.md](../GOVERNANCE.md).

## Verification

- [ ] `cargo check --workspace` and relevant `cargo test` pass (or docs-only: explain)
- [ ] `python -m qat_bench verify <run>` and `python -m qat_bench claims check` pass when a claim or bench artefact changes
- [ ] `flutter analyze` / `flutter test` pass when `app/` or `qat-ffi` changes
- [ ] `cargo audit` / dependency and licence review done when dependencies change
- [ ] Relative links checked; SVG/XML and YAML parsed where applicable
- [ ] Screenshots or captures attached for UI changes (no personal data)

## Safety, licence and hygiene

- [ ] Original code is Apache-2.0 (inbound = outbound); no AGPL/GPL/non-commercial upstream code copied or linked
- [ ] New dependencies and provenance recorded (`THIRD_PARTY_NOTICES.md`, `CREDITS.md`, SBOM as applicable)
- [ ] Brand assets remain © 2026 Yousof Almalkawi and outside the Apache-2.0 code licence
- [ ] No secrets, tokens, real `QAT_HOME` keys, `.state/orchestrator`, `RESUME.md`, build output or user data
- [ ] Default-deny, operator-held keys and authorised-use only are preserved; no offensive defaults
- [ ] Platform wording is accurate: Windows verified; Linux / Ring-0 **UNVERIFIED** unless a Linux receipt is linked

## Notes for reviewers

<!-- Trade-offs, follow-ups, open questions. Keep not-yet work out of the claim surface. -->
