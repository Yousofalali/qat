# Governance — QAT (قَطّ)

**Status:** v1.0.0 · 2026-12-20 · Jordan.

QAT is an open-source project founded and maintained by **[Yousof Al-Ali Al-Malkawi](https://steadywrk.app/yousof)** under **STEADYWRK**. This document says who decides what, how claims are governed, and what a contributor can expect.

## 1. Principles

1. **Truth before comfort.** A claim is true at the commit where its command exited 0 and the log is linked. No unmeasured superlatives.
2. **Evidence is public.** Benchmarks, failures, BLOCKED tasks and corrections are published together.
3. **Scope, not weapons.** Default-deny, operator-held keys, no offensive defaults, authorised-use only.
4. **Open by default.** Apache-2.0 core; issues, roadmap and design in the open. Security reports go through `SECURITY.md`.
5. **Built in Jordan, for the world.** Arabic and English; open to contributors from any country.

## 2. Roles

| Role | Who | Responsibility |
|---|---|---|
| **Maintainer (BDFL, for now)** | Yousof Al-Ali Al-Malkawi | Final call on roadmap, releases, claims and security; merge authority |
| **Maintainers** (as added) | named in `MAINTAINERS.md` when created | Review, triage, release duties for their area |
| **Contributors** | anyone | PRs, docs, benchmark fixtures, issues, translations |
| **Security reporters** | anyone | private disclosure via `SECURITY.md`; never public issue for a 0-day |
| **Sponsors** | see `SPONSORS.md` | funding only — no claim, no veto, no access to other users' data |

Until a `MAINTAINERS.md` exists, the founder is the sole code owner. This is a small 1.0 project; governance will add maintainers as sustained contributors appear.

**How to become a maintainer:** sustained contribution over time (merged PRs, helpful reviews, docs, benchmark fixtures), then an invitation from the maintainer. There is no application form and **no sponsorship shortcut**: funding buys no maintainer seat, no roadmap control, and no claim influence.

## 3. Decisions

- **Routine changes / bug fixes:** PR + review + CI green → squash merge.
- **Public claims (benchmark numbers, "supports X", security statements):** must go through `docs/CLAIMS.md` + `claims/CLAIMS.json` (`qat_bench claims check`). A claim without a registered level and a receipt does not merge.
- **Roadmap / breaking design:** open an issue with the `rfc` label; the maintainer decides and records the decision.
- **Security:** private report → triage → fix → disclosure per `SECURITY.md`; no public detail before a fix.
- **Licence / provenance:** changes require the provenance table + licence compliance checklist (`docs/LICENSE_COMPLIANCE.md`); no AGPL/GPL/NC code may be copied or linked into the Apache-2.0 core.
- **Conflicts of interest:** a maintainer or sponsor with a stake in a benchmark result discloses it and does not unilaterally certify that result. Sponsors buy no roadmap control, no placement, and no claim influence (`SPONSORS.md`).

## 4. Claims governance (the unusual part)

- Claim levels: **L0** (statement of design) → **L1** (measured, one host, raw run) → **L2** (reproduced) → **L3** (comparative, named scope + baselines) → **L4** (#1 / SOTA — pre-registered, all baselines, external reproduction).
- Every public number must trace to raw JSONL, fixture/grader hashes, commit and UTC date. Failures and BLOCKED tasks stay published.
- We may never call QAT "#1", "best", "secure", "unhackable", "state-of-the-art" or "first" without the corresponding evidence.
- Corrections are appended, not silently edited.

## 5. Release process

Tag `vX.Y.Z` → CI green (`cargo check/test --workspace`, `pytest`, `flutter analyze`, `flutter build windows --release`, `cargo audit`) → `SHA256SUMS` + artefacts + provenance/SBOM → GitHub Release → update `CHANGELOG.md` + `llms.txt` + `CITATION.cff`.
A release candidate stays private until the public release gates are green: `cargo check/test --workspace`, `pytest`, `flutter analyze`, `flutter test`, `flutter build windows --release`, `qat_bench verify`, `claims check`, final smoke, secret scan, and a provenance/licence check. Windows is verified; Linux/Ring-0 stays `UNVERIFIED` until a Linux host runs the eBPF tests.

## 6. Brand & licence

- **Code:** Apache-2.0 (see `LICENSE`, `NOTICE`); inbound contributions are accepted under Apache-2.0 (inbound = outbound).
- **Brand assets** (`assets/brand/`, logo, wordmark, Relief art) are © 2026 Yousof Al-Ali Al-Malkawi and are **not** covered by the code licence. No endorsement/affiliation claim may be implied by using them.
- **Name:** QAT / قَطّ; do not use the name for a fork without saying it is a fork.
- **Third-party notices:** `THIRD_PARTY_NOTICES.md` and `CREDITS.md` are binding. Upstream repo licences (7 AGPL, 1 GPL, 1 PolyForm-NC, 1 conflict) are reference-only; no code copied or linked.

## 7. Amendments

Changes to this document are ordinary PRs, but a change to §4 (claims) or §6 (licence/brand) needs a public issue and a one-week comment period. The maintainer records the decision in the PR.

**Contact:** [hello@steadywrk.app](mailto:hello@steadywrk.app) · [steadywrk.app](https://steadywrk.app/) · [Yousof Al-Ali Al-Malkawi](https://steadywrk.app/yousof)
