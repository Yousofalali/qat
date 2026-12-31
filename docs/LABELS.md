# Issue and PR labels

**QAT (قَطّ) · the label vocabulary for this repository**

Labels are how contributors find work and how reviewers route it. This file
defines the labels this project uses, what each one promises, and the suggested
path-based rules for an `actions/labeler` setup. GitHub is the source of truth
for the actual labels; if a label here does not exist yet, a maintainer can
create it from this table.

## Core on-ramp labels

| Label | Colour | Use for | Do not use for |
|---|---|---|---|
| `good first issue` | `#7057ff` | A scoped, self-contained task with a clear acceptance test, a pointer to the relevant files, and no dependency on maintainer-only keys or hardware. | Vague ideas, research, or anything needing a design decision first. |
| `help wanted` | `#008672` | Work we want done but that is larger or less specified than a good first issue, or where a maintainer lacks the required host (Linux/BPF, macOS, another benchmark host). | Good first issues (use both only if genuinely both). |
| `vector` | `#d4c5f9` | New or corrected conformance/negative fixtures or mutation cases for `.qat-proof` / verifier behaviour. | General bug reports without a proof input. |
| `conformance` | `#0e8a16` | Verifier conformance suite, `standards/conformance/`, interop or cross-verifier disagreement. | Product features with no conformance surface. |
| `docs` | `#0075ca` | Glossaries, guides, README corrections, broken links, FAQ, translations, evidence wording. | Spec changes (use `spec`) or code comments alone. |
| `spec` | `#5319e7` | Changes to the proof format, wire spec, canonicalisation, schemas, or a normative requirement. | A doc typo (use `docs`). |
| `arabic` | `#fbca04` | Arabic translation, RTL review, or Arabic/English parity fixes in docs or UI. Combine with `docs` or the surface label. | Machine translation dropped in without review. |

## Supporting labels

| Label | Colour | Use for |
|---|---|---|
| `bug` | `#d73a4a` | Unexpected behaviour or a crash with a reproduction. |
| `enhancement` | `#a2eeef` | A proposed capability or improvement with a problem statement. |
| `claims` | `#b60205` | A claim, evidence register or benchmark-result correction. |
| `benchmark` | `#1d76db` | QAT Bench v0 or ProofBench suites, runs, runners, submissions. |
| `security` | `#ee0701` | A **fixed** security issue that can be public; never a live vulnerability report (use private reporting). |
| `triage` | `#ededed` | Needs a maintainer decision, a repro, or a label before work starts. |
| `wontfix` | `#ffffff` | Out of scope, off-policy, or declined with a reason. |

## Which label for which issue

| If the issue is about… | Apply |
|---|---|
| a clean/tampered `.qat-proof` fixture or mutation case | `vector`, `conformance` |
| the verifier conformance suite, manifest or interop | `conformance` |
| the Sijill wire spec, canonicalisation, JSON schema | `spec` |
| an Arabic doc or RTL fix | `arabic`, `docs` |
| a glossary, guide, link or wording fix | `docs` |
| an independent verifier or boundary test | `help wanted` (and `good first issue` if scoped) |
| a benchmark run on another host or ProofBench entry | `benchmark`, `help wanted` |
| a claims/evidence correction | `claims` |
| an MCP/agent proxy or scope bug | `bug` |
| a proposed new capability | `enhancement` |

`good first issue` is a promise: the issue states the files, the acceptance
test, and how to run it. Remove the label once work is claimed and a PR is open;
keep `help wanted` if more hands are still useful.

## Suggested `actions/labeler` rules

This is the `.github/labeler.yml`-style mapping the project intends to use.
**It is a proposal, not wired yet** — the repository has no labeler workflow as
of v2.3.0. Labels that do not exist are skipped by the action; create them from
the tables above first. Paths are relative to the repository root.

```yaml
# .github/labeler.yml — proposed. Requires actions/labeler v5+ and the labels above.
docs:
  - changed-files:
      - any-glob-to-any-file:
          - "docs/**"
          - "*.md"
          - "!CHANGELOG.md"
          - "!CONTRIBUTING.md"
spec:
  - changed-files:
      - any-glob-to-any-file:
          - "docs/QAT_PROOF_SPEC.md"
          - "docs/specs/**"
          - "schemas/**"
          - "standards/**"
conformance:
  - changed-files:
      - any-glob-to-any-file:
          - "standards/conformance/**"
          - "crates/qat-verify-wasm/**"
vector:
  - changed-files:
      - any-glob-to-any-file:
          - "standards/conformance/vectors/**"
          - "crates/qat-verify-wasm/tests/fixtures/**"
arabic:
  - changed-files:
      - any-glob-to-any-file:
          - "docs/ar/**"
          - "README.ar.md"
          - "app/lib/l10n/**"
benchmark:
  - changed-files:
      - any-glob-to-any-file:
          - "bench/**"
          - "benchmarks/**"
          - "python/qat_bench/**"
claims:
  - changed-files:
      - any-glob-to-any-file:
          - "claims/**"
          - "docs/CLAIMS.md"
```

Notes:

- The `arabic` globs are illustrative: Arabic copy currently lives inline in
  `README.md` and several docs. Add concrete paths here when a translation lands.
- `vector` and `conformance` overlap on purpose; a new fixture is both.
- Labels are routing, not authority. A `security` label does not make a public
  report safe; see [SECURITY.md](../SECURITY.md).

See also: [CONTRIBUTING.md](../CONTRIBUTING.md) ·
[good first issues](https://github.com/Yousofalali/qat/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) ·
[docs/GLOSSARY.md](GLOSSARY.md).
