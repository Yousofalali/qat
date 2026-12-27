# QAT Verifier Conformance — v1.0 (draft)

**Status:** public draft, version 1.0.0, 2026-12-20. This is a conformance suite for
verifiers of the QAT proof bundle format `qat-sijill/1`. It is not an IETF
submission, not a certification, and not a security audit. Comments and
adversarial vectors are welcome through the repository issue tracker.

| | |
|---|---|
| Format under test | `.qat-proof` bundle, `qat-sijill/1` (see [`docs/specs/draft-almalkawi-qat-sijill-00.md`](../../docs/specs/draft-almalkawi-qat-sijill-00.md)) |
| Machine-readable vectors | [`vectors/manifest.json`](vectors/manifest.json) (`qat-conformance-vectors/1`, 1.0.0) |
| Reference verifier | [`docs/wasm/qat_verify.wasm`](../../docs/wasm/qat_verify.wasm), driven through [`docs/wasm/verify_shim.js`](../../docs/wasm/verify_shim.js) |
| Reference wasm SHA-256 | `41e9e21c442e2a7619575fd89ce9b9ce3845ec83e88596e5ebd896461f1cb182` (407,999 bytes, `qat-verify-wasm 2.7.0`, Linux x86_64 build) |
| Reference report schema | `qat-verify-report/1` |
| Conformance report schema | `qat-conformance-report/1` |
| Runner | [`conformance.py`](conformance.py) — Python 3.9+ stdlib and Node 18+ only |
| Recorded run | 2026-12-27 · 36/36 cases passed · Node v26.15.1, Windows x64 · [report](results/conformance-report.json) |
| Rebuild the reference wasm | `scripts/build_verify_wasm.sh --check` (Rust 1.100.1, `wasm32-wasip1`, `--locked`, remapped paths) |

> **Honest scope.** This suite checks that a verifier produces the right verdict,
> localisation and report fields for a fixed, finite set of proofs and mutations.
> Passing it does not prove a verifier is bug-free, does not certify an
> organisation, and says nothing about the custody of signing keys, the truth of
> the actions recorded in a ledger, or compliance with any law or framework. The
> reference implementation is first-party and has not been independently audited.

## 1. What a conforming verifier must do

A conforming `qat-sijill/1` verifier consumes one proof JSON document and emits
a `qat-verify-report/1` report. The normative keywords MUST, MUST NOT and SHOULD
are used as in RFC 2119/8174. “Reference outcomes” below are the exact values in
the vector manifest; a verifier is conforming for v1.0 only if it matches every
required outcome (all 36 cases by default).

### 1.1 Input handling

- MUST accept UTF-8 JSON and MUST reject a leading UTF-8 BOM as a codec
  `error`, not as a proof `invalid` (F05).
- MUST reject malformed JSON, truncated JSON, trailing data and duplicate object
  keys as `verdict: "error"` with `records: 0` and no record rows (T21, F05).
- MUST reject schema violations — missing required fields, unknown enum
  variants, wrong field types — as `verdict: "error"` (T22).
- MUST ignore unknown fields at every level and MUST NOT depend on JSON key
  order or whitespace; reserialising an otherwise valid proof MUST still verify
  (T20).
- MUST treat the document as untrusted input. Parsing, verification and report
  construction MUST NOT write files or use the network. (The reference verifier
  is a WASI module with no filesystem or network imports.)
- MUST distinguish `valid`, `invalid` (well-formed proof that fails a check) and
  `error` (input could not be decoded/parsed). A malformed proof MUST NOT be
  reported as a normal `invalid` with record-level findings.

### 1.2 Integrity checks

For a well-formed proof, a conforming verifier MUST recompute and check, at
minimum, everything exercised by the vectors:

| Area | What must be checked | Vectors |
|---|---|---|
| Record content | Canonical preimage BLAKE3 digest equals the record `id`/`blake3`; SHA-256 digest matches; the record Ed25519 signature verifies under the embedded public key | T01, T03, T04, T05, T07–T09, T14, T15 |
| Key binding | Each record’s `public_key` equals the bundle’s `ledger_public_key`; every record is flagged `public-key` when it does not | T13 |
| Chain | `prev_hash` links to the previous record id; genesis is 32 zero bytes; sequence is contiguous from 1; timestamps do not go backwards | T06, T14, T15 |
| DAG and edges | Node `parents` reference earlier node ids; edge `from` and `to` reference earlier node ids; edge endpoints are localised to the offending record | T07, T08, T09 |
| Mirrors and head | `snapshot.nodes` and `snapshot.edges` exactly mirror the replay log; `snapshot.head` equals the newest record id; `snapshot.as_of_us` is not earlier than the newest record timestamp | T01, T02, T16–T19, T23 |
| Envelope | Recomputed `bundle_hash` equals the declared one; the bundle Ed25519 signature verifies under `ledger_public_key`; `issued_at_us` is covered | T10, T11, T12 |
| Record count | The report’s `records` and `record_reports` length reflect the records actually present (e.g. 9 after the last record is dropped) | T16, T23 |

The canonical preimage, hash construction and signature domains are defined by
the wire spec; this document does not restate them. The reference vectors are
the arbiter for v1.0.

### 1.3 Report and exit-code contract

A conforming verifier’s report MUST carry these fields (extra fields are
allowed):

| Field | Meaning |
|---|---|
| `verdict` | `"valid"`, `"invalid"` or `"error"` |
| `ok`, `verified` | booleans; `true` only for `valid` |
| `records` | number of records present in `snapshot.records` (0 for `error`) |
| `head` | declared snapshot head (empty string for `error`) |
| `flagged_records` | ascending 1-based positions of records with at least one finding |
| `checks` | bundle-level checks with `{id, ok}`; failed ids must match the manifest |
| `record_reports` | one row per record, with `position`, `status` (`ok`/`flagged`), `flags` and `issues` |
| `issues`, `errors` | human-readable findings; empty for `valid` |
| `first_invalid` | object locating the first finding, or null |
| `bundle_hash`, `computed_bundle_hash`, `ledger_public_key`, `snapshot` | observed values for auditability |
| `error` | for `invalid`: `"sijill proof verification failed: "` + joined issues; for `error`: codec message; null for `valid` |

Exit codes: **0** for `valid`; **1** for `invalid` and `error`; the `verdict`
field distinguishes the latter two. (The reference wasm emits 1 for codec errors;
a non-zero code other than 1, or 0 for anything but `valid`, is non-conforming.)

Localisation is part of conformance. A verifier that returns the right overall
`invalid` verdict but does not flag the right record — or flags extra records —
fails the vector. Flags used in the manifest are: `content-blake3`,
`content-sha256`, `signature`, `blake3-field`, `prev-hash`, `parent-not-earlier`,
`edge-source-not-earlier`, `edge-target-not-earlier`, `public-key`, `sequence`,
`timestamp`, `nodes_mirror`, `edges_mirror`, `bundle_hash`, `bundle_signature`,
`head`, `as_of`. Failed bundle-check ids used here are `nodes_mirror`,
`edges_mirror`, `bundle_hash`, `bundle_signature`, `head`, `as_of`.

The exact expected flags per record are in the manifest (`expected.record_flags`)
and must be matched element-wise for the listed positions. This is stricter than
checking only the verdict: it is how replay, localisation and mirror edits are
distinguished.

### 1.4 Required outcomes

All of these are mandatory for v1.0. The runner executes them, but a verifier in
another language can consume the vectors directly.

**The four headline checks:**

| ID | Requirement | Expected |
|---|---|---|
| R01 | Accept the 7-record sample, [`docs/wasm/sample.qat-proof`](../../docs/wasm/sample.qat-proof) (4 nodes + 3 edges) | `valid`, exit 0, 7 records, no flags, no failed checks |
| R02 | Reject the #3-tampered sample, [`docs/wasm/sample-tampered.qat-proof`](../../docs/wasm/sample-tampered.qat-proof): record 3 label changed to “workspace/payroll.csv” in both record and mirror | `invalid`, exit 1, 7 records, flagged `[3]` with flags `content-blake3`, `content-sha256`, `signature`; failed checks `bundle_hash`, `bundle_signature` |
| R03 | Reject the 7-record sample with a bad bundle signature (first hex nibble flipped) | `invalid`, exit 1, 7 records, no record flags; failed check `bundle_signature` only |
| R04 | Reject the 7-record sample with a wrong bundle hash (first hex nibble flipped) | `invalid`, exit 1, 7 records, no record flags; failed check `bundle_hash` only |

**The 24-vector tamper suite** (`T01`–`T24`) mirrors the 24 tests in
[`crates/qat-verify-wasm/tests/tamper.rs`](../../crates/qat-verify-wasm/tests/tamper.rs)
one-for-one, applied to the 10-record clean vector
([`clean-vector.qat-proof`](../../crates/qat-verify-wasm/tests/fixtures/clean-vector.qat-proof)).
`T20` and `T24` are positive controls; `T21` and `T22` use one representative
input each from the grouped malformed-input and schema-violation tests (the full
sets remain in `tamper.rs`). The manifest records the exact mutation ops, so the
vectors are reproducible without reading Rust.

| ID | Mutation / control | Verdict | Flagged | Failed checks |
|---|---|---|---|---|
| T01 | Record 1 node label edited in the record only | invalid | 1 | nodes_mirror, bundle_hash, bundle_signature |
| T02 | Record 1 label edited in both record and mirror | invalid | 1 | bundle_hash, bundle_signature |
| T03 | Record 3 `sha256` field flipped | invalid | 3 | nodes_mirror, bundle_hash, bundle_signature |
| T04 | Record 3 `blake3` field flipped | invalid | 3 | nodes_mirror, bundle_hash, bundle_signature |
| T05 | Record 4 Ed25519 signature flipped | invalid | 4 | nodes_mirror, bundle_hash, bundle_signature |
| T06 | Record 3 `prev_hash` flipped | invalid | 3 | bundle_hash, bundle_signature |
| T07 | Record 4 first parent DAG reference flipped | invalid | 4 | nodes_mirror, bundle_hash, bundle_signature |
| T08 | Record 7 `edge.from` endpoint flipped | invalid | 7 | edges_mirror, bundle_hash, bundle_signature |
| T09 | Record 8 `edge.to` endpoint flipped | invalid | 8 | edges_mirror, bundle_hash, bundle_signature |
| T10 | Bundle Ed25519 signature flipped | invalid | — | bundle_signature |
| T11 | `bundle_hash` field flipped | invalid | — | bundle_hash |
| T12 | `issued_at_us` incremented by 1 | invalid | — | bundle_hash, bundle_signature |
| T13 | `ledger_public_key` replaced with 0x11×32; every record flagged `public-key` | invalid | 1–10 | bundle_hash, bundle_signature |
| T14 | Record 5 `sequence` set to 99 | invalid | 5 | nodes_mirror, bundle_hash, bundle_signature |
| T15 | Record 3 `created_at_us` set to 1 (backwards) | invalid | 3 | nodes_mirror, bundle_hash, bundle_signature |
| T16 | Last record removed from `snapshot.records` | invalid | — | edges_mirror, head, bundle_hash, bundle_signature |
| T17 | `snapshot.nodes` mirror label edited only; no record row flags | invalid | — | nodes_mirror, bundle_hash, bundle_signature |
| T18 | `snapshot.head` replaced with 0xcd×32 | invalid | — | head, bundle_hash, bundle_signature |
| T19 | `snapshot.as_of_us` set to 1 | invalid | — | as_of, bundle_hash, bundle_signature |
| T20 | Unknown fields at five levels plus pretty re-serialisation | valid | — | — |
| T21 | Raw input is not JSON (one of 8 malformed inputs) — `verdict: error` | error | — | — |
| T22 | Required `bundle_hash` removed (one of 7 schema violations) — `verdict: error` | error | — | — |
| T23 | Records/nodes/edges emptied and head/as_of reset without re-signing | invalid | — | bundle_hash, bundle_signature |
| T24 | Unmodified clean vector; pinned key/hash/head constants | valid | — | — |

The exact per-record flag lists (for example T01 must produce
`["content-blake3","content-sha256","signature"]` on record 1, and T04 must
produce `["blake3-field","content-blake3"]` on record 3) and the error substrings
for T21/T22 are in the manifest. They are part of the requirement.

**Fixture acceptance/rejection set** — the runner also executes eight fixtures
that anchor the suite to real repository artifacts:

| ID | Fixture | Records | Expected |
|---|---|---|---|
| F01 | [`docs/wasm/sample.qat-proof`](../../docs/wasm/sample.qat-proof) | 7 | valid |
| F02 | [`docs/wasm/sample-tampered.qat-proof`](../../docs/wasm/sample-tampered.qat-proof) | 7 | invalid, record 3 flagged |
| F03 | [`clean-vector.qat-proof`](../../crates/qat-verify-wasm/tests/fixtures/clean-vector.qat-proof) | 10 | valid |
| F04 | [`smoke-05-proof.qat-proof`](../../crates/qat-verify-wasm/tests/fixtures/smoke-05-proof.qat-proof) | 1 | valid |
| F05 | [`smoke-05-proof-bom-tampered.qat-proof`](../../crates/qat-verify-wasm/tests/fixtures/smoke-05-proof-bom-tampered.qat-proof) | 0 | error (leading BOM) |
| F06 | [`wargame-v1.2.0.qat-proof`](../../crates/qat-cli/tests/fixtures/wargame-v1.2.0.qat-proof) | 135 | valid (128 attack + 6 control + 1 summary records) |
| F07 | [QB-01 clean proof](../../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/clean-proof.qat-proof) | 300 | valid |
| F08 | [QB-01 tampered proof](../../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/tampered-proof.qat-proof) | 300 | invalid (3 mirror-only edits; no record flags) |

F06–F08 are the extended fixtures: they exercise scale (135 and 300 records) and
the mirror-only tamper shape that leaves every record individually valid. They
run by default. The manifest pins the SHA-256 of every fixture and of the wasm
and shim; if any pinned byte changes, the runner reports an environment
integrity failure instead of a pass.

## 2. Report format

### 2.1 Conformance report (`qat-conformance-report/1`)

`conformance.py` writes one JSON document. Top-level fields:

```jsonc
{
  "schema": "qat-conformance-report/1",
  "tool": { "name": "qat-conformance", "version": "1.0.0" },
  "generated_at": "2026-12-20T00:00:00Z",
  "manifest": { "path": "...", "sha256": "...", "schema": "qat-conformance-vectors/1", "version": "1.0.0", "date": "2026-12-20" },
  "verifier": {
    "name": "qat-verify-wasm", "wasm": "docs/wasm/qat_verify.wasm",
    "wasm_sha256_expected": "...", "wasm_sha256_actual": "...", "wasm_bytes": 407999,
    "shim": "docs/wasm/verify_shim.js", "shim_sha256_expected": "...", "shim_sha256_actual": "...",
    "report_schema": "qat-verify-report/1", "node": "...", "node_version": "v24.20.0"
  },
  "environment": { "platform": "...", "python": "3.13.17", "node": "..." },
  "integrity": { "fixtures": [ { "id": "F01", "path": "...", "expected_sha256": "...", "actual_sha256": "...", "ok": true } ], "ok": true, "errors": [] },
  "summary": {
    "status": "pass", "cases": 36, "passed": 36, "failed": 0,
    "groups": { "fixture": { "cases": 8, "passed": 8 }, "required": { "cases": 4, "passed": 4 }, "tamper": { "cases": 24, "passed": 24 } },
    "duration_ms": 1234
  },
  "cases": [
    {
      "id": "R02", "group": "required", "description": "Reject the sample with record 3 tampered",
      "status": "pass", "expected": { "...": "from manifest" },
      "actual": { "exit_code": 1, "verdict": "invalid", "ok": false, "verified": false, "records": 7,
                  "flagged_records": [3], "failed_checks": ["bundle_hash", "bundle_signature"],
                  "record_flags": { "3": ["content-blake3", "content-sha256", "signature"] } },
      "failures": [], "verifier_ms": 14.2
    }
  ],
  "mismatches": []
}
```

`cases[].actual` is the observed subset that the expectations are evaluated
against (`exit_code`, `verdict`, `ok`, `verified`, `records`,
`flagged_records`, `failed_checks` sorted, `record_flags`, `head`,
`bundle_hash`, and a bounded `error`). `failures` is empty for a pass.
`mismatches` lists `{id, failures}` for every failed case and is empty on a
pass. `summary.status` is `"pass"` only when every case passed and no harness or
integrity error occurred. A report is self-describing: it pins the manifest,
wasm and shim hashes it ran against.

### 2.2 Verifier report (`qat-verify-report/1`)

The wasm verifier writes one report to stdout. The fields used by this suite are
listed in §1.3; the full reference shape includes `snapshot` (counts, head,
`as_of_us`) and per-record `checks`, `computed_blake3` and `computed_sha256`.
A verifier that emits a different report schema may still consume the manifest
independently; its conformance claim must name the schema it emits.

## 3. How to run

Prerequisites: Python 3.9+ with only the standard library, Node 18+ on `PATH`
(verified on v24.20.0), and the checked-out repository with the wasm and
fixtures pinned by the manifest. No Rust build is needed; no network access is
used.

From the repository root:

```powershell
# Windows
python standards\conformance\conformance.py
```

```bash
# macOS / Linux
python3 standards/conformance/conformance.py
```

The default report path is
[`standards/conformance/results/conformance-report.json`](results/conformance-report.json).
Useful options: `--out PATH`, `--node PATH`, `--repo-root PATH`,
`--timeout SECONDS`, `--quiet` (failures and summary only). The runner verifies
fixture/wasm/shim hashes first, runs all fixtures, required checks and the 24
tamper vectors through one Node process using the shared `verify_shim.js`, then
evaluates every expectation. Exit codes: **0** pass, **1** conformance or
integrity failure, **2** could not load the manifest or harness. A report is
still written on failure.

Expected tail of a passing run:

```text
SUMMARY: 36/36 passed, 0 failed - PASS
  fixture: 8/8 passed
  required: 4/4 passed
  tamper: 24/24 passed
report: .../standards/conformance/results/conformance-report.json
```

`cargo test -p qat-verify-wasm` and
`node crates/qat-verify-wasm/scripts/headless_smoke.cjs` remain the crate-level
tests; they cover additional Rust-side cases (the full grouped malformed/schema
sets, differential checks, report-codec tests). This suite is the
language-independent, report-level contract and does not replace them.

## 4. How to submit results

1. Implement or adapt a verifier that emits a `qat-verify-report/1`-compatible
   report, or map your report into the fields in §1.3. The manifest is the
   source of truth; you do not have to use the reference wasm.
2. Run the vectors against your implementation with the manifest version and
   hashes you used. Keep your raw report and the SHA-256 of the manifest and
   any executable you built.
3. Open an issue at <https://github.com/Yousofalali/qat/issues> titled
   `conformance: <verifier name> <version>` and attach or link the JSON report,
   plus: implementation name/language/commit, report schema emitted, manifest
   SHA-256, OS/Node version, and a public contact. Do not include secrets or
   customer data.
4. Maintainers (and, once formed, the Conformance working group) review the
   submission against the manifest. Passing submissions are listed as
   *self-reported conformance runs* with their report hashes; listing is by
   consent and is not an endorsement. Disagreements about expected behaviour are
   resolved publicly as spec/vector issues; a vector change bumps the manifest
   version and invalidates old claims against the new version.

There is no fee to submit, no pay-to-play listing and no implied certification.
A conformance run is a reproducible statement about one verifier version and one
manifest version. It does not make the submitter a member of any alliance or
certify their product. If you find a vector where the reference implementation
and the written spec disagree, that is a bug report — please open it with the
input and both outputs.

## 5. Versioning, claims and limits

- **Versioning.** The manifest uses semantic versioning: added vectors or
  clarified expectations bump minor; changed expectations or report fields bump
  major. Every conformance claim must name the manifest version and SHA-256, the
  wasm/shim or implementation hash, and the date. Old results remain valid only
  for the manifest they ran.
- **Claims.** A passing result supports exactly this claim: “on manifest
  `qat-conformance-vectors/1` v1.0.0, verifier X produced the expected reports
  for the listed 36 cases.” It does not support “secure”, “compliant”,
  “audited”, “bug-free” or “certified” without a separate, named audit.
- **Reference is first-party.** `qat_verify.wasm` and the vectors were authored
  in the same repository. Expectation values were derived from
  `tamper.rs` and then executed against the wasm; this is regression evidence,
  not independent validation. Independent implementations are the point of the
  conformance programme.
- **Finite coverage.** 24 tamper vectors, 8 fixtures and 4 headline checks are
  targeted mutations, not exhaustive fuzzing. Untested paths (extremely large
  proofs, non-UTF-8 encodings, unusual JSON numbers, unknown future record
  kinds, key rotation) may still differ between implementations. Report them as
  proposed vectors.
- **What it does not test.** Key custody or whether the ledger key belongs to
  the claimed operator; whether recorded actions actually happened; policy
  quality or runtime containment; availability, side channels, denial of
  service, parser memory safety; host integrity; legal or regulatory compliance;
  model safety or alignment. Those are separate audit questions — see
  `strategy/CERTIFICATION_PROGRAM.md` in the QATT strategy workspace.
- **Recorded run.** The checked-in
  [`results/conformance-report.json`](results/conformance-report.json) was
  produced on 2026-12-20 from a clean checkout of this repository with the
  pinned wasm, Node v22.24.0 and Python 3.12 on Linux x64: **36/36 passed**.
  Re-run the command above to reproduce it; the report contains the exact
  hashes and per-case timings. The first recorded run (Windows x64, Node
  v24.20.0) could not be reproduced from a clone: its manifest pinned the
  SHA-256 of a CRLF copy of F02 and pointed F06 at `dist/`, which is
  git-ignored. Both manifest entries were corrected, the reference wasm was
  rebuilt from the v2.4.0 source (the previous file reported
  `qat-verify-wasm 2.0.0`), and the report was recorded again.
- **Reproduce in CI.** The `Verifier conformance + wasm rebuild` job in
  `.github/workflows/evidence.yml` runs the suite on every push and pull
  request and fails unless `scripts/build_verify_wasm.sh --check` shows the
  checked-in wasm is byte-identical to a rebuild of the same commit.

## 6. Adding vectors

Propose a new vector by editing `vectors/manifest.json` in a pull request: add
the fixture pointer (or mutation ops) and the exact expected `verdict`,
`exit_code`, `records`, `flagged_records`, `failed_checks` and any
`record_flags`. Update the count and version. Do not copy large proof files into
`vectors/`; point at the existing fixture under `docs/wasm/`, `crates/`, `bench/`
or `crates/` and pin its SHA-256. An adversarial vector that the reference fails
is the most useful contribution: include the proof, expected behaviour, and the
spec clause it violates.
