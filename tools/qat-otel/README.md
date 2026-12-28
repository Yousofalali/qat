# QAT Aegis → OpenTelemetry-shaped span export (experimental bridge)

A small Python 3 standard-library CLI that projects a QAT Aegis evidence bundle
or bare receipt (`qat-aegis.receipt/1`) into a **minimal OTLP/JSON-shaped
`resourceSpans` document** with one span named `qat.aegis.effect` and
receipt-digest correlation attributes.

## Scope and non-claims

**Read this first.**

- This is an **experimental correlation bridge**, **NOT a certified or validated
  OpenTelemetry implementation**. It does not claim OpenTelemetry semantic
  convention conformance, including the separate, unstable GenAI semantic
  conventions. There are no `gen_ai.*` attributes and no official GenAI span
  shape is asserted.
- The output is a **minimal OTLP/JSON-shaped JSON document**, not an OTLP
  request or export pipeline. **No OTLP transport, exporter, authentication,
  TLS, batching, retry, SDK integration, or collector ingestion is implemented
  or tested.** The bridge does not send telemetry anywhere; it only writes JSON.
- The envelope uses OTLP/JSON field names (`resourceSpans`, `scopeSpans`,
  `traceId`, `spanId`, `attributes`, etc.) so an adapter can later translate
  it. All resource and span attribute names are **QAT-namespaced (`qat.*`)**;
  no standard `service.name`, semantic-convention, or GenAI attributes are
  emitted. There is no `schemaUrl`.
- **No trusted timestamp is available.** `receipt.created_at_us` and
  `execution.duration_ms` are producer-reported receipt fields, not trusted
  time. The span deliberately **omits `startTimeUnixNano` and
  `endTimeUnixNano`** rather than inventing times or using misleading zeros.
  Recorded metadata is carried as `qat.*` attributes, and
  `qat.aegis.span.timestamps` is `"omitted"`.
- **Verification is bounded.** For a complete bundle the existing local
  `qat aegis verify --json` verifier is invoked when available. Without an
  out-of-band `--public-key`, verification is `self-consistent` only (the
  ledger key embedded in the bundle checks the bundle). A bare receipt, or a
  bundle converted with `--no-verify` or without a local verifier, receives
  only deterministic structural/hash checks and is marked
  `verification.status: "structural_only"` and `tamper.check: "not_run"`.
  Structural checks are **not** signature or tamper verification.
- Aegis trusts the recorder. A compromised host or recorder can produce
  self-consistent evidence that does not reflect actual effects. Aegis v0
  covers regular-file content effects only. As with any telemetry, spans are
  correlation hints from the same producer, not independent corroboration.
- **Data minimisation is allowlist-based.** Free-text actor/program/workspace
  labels, effect paths, previews, confinement notes, stdout/stderr previews,
  decision reason strings, policy contents, and authorization/attestation
  payloads are never copied. The raw-input digest still commits the entire
  input file bytes (including unexported content), and deterministic trace/span
  IDs are stable linkable identifiers, not anonymisation.

These boundaries are also reflected in the emitted attributes
(`qat.aegis.bridge.experimental`, `qat.aegis.time.trust`,
`qat.aegis.span.timestamps`, `qat.aegis.verification.status`,
`qat.aegis.tamper.check`).

## Files

- `aegis_to_otel.py` — converter and CLI (stdlib only).
- `tests/test_aegis_to_otel.py` — `unittest` suite (real tracked fixtures,
  synthetic redaction, determinism, malformed input, verifier paths).
- `examples/allowed.otel.json` — example output for
  `examples/aegis-demo/allowed.aegis.json`, verified locally.
- `examples/blocked.otel.json` — example output for
  `examples/aegis-demo/blocked.aegis.json`, verified locally.

Inspected context: `ROADMAP.md` (v3.1 P1 standards bridges), tracked Aegis
fixtures in `examples/aegis-demo/`, `docs/specs/README.md`,
`crates/qat-aegis/src/receipt.rs`, `crates/qat-sandbox/src/lib.rs`,
`tools/qat-intoto/` (the existing in-toto bridge pattern), and the observability
notes in `research/09-time-skipping-techniques.md` §3.5.

## Usage

Run from the repository root (PowerShell or bash):

```powershell
# verified (when a local QAT binary is available) -> JSON on stdout
python tools/qat-otel/aegis_to_otel.py examples/aegis-demo/allowed.aegis.json

# write to a file; stdout stays empty on success
python tools/qat-otel/aegis_to_otel.py examples/aegis-demo/allowed.aegis.json `
  -o tools/qat-otel/examples/allowed.otel.json

# pin the ledger public key for an identity-pinned self-consistency check
python tools/qat-otel/aegis_to_otel.py examples/aegis-demo/allowed.aegis.json `
  --public-key cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373

# explicit non-default downgrade: structural/hash checks only
python tools/qat-otel/aegis_to_otel.py examples/aegis-demo/allowed.aegis.json --no-verify

# fail instead of falling back when no local verifier is available
python tools/qat-otel/aegis_to_otel.py examples/aegis-demo/allowed.aegis.json --require-verify

# attach the exported span to an existing W3C trace context
python tools/qat-otel/aegis_to_otel.py examples/aegis-demo/allowed.aegis.json `
  --traceparent 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01

# bare receipt (top-level schema qat-aegis.receipt/1) -> structural_only
python tools/qat-otel/aegis_to_otel.py path/to/receipt.aegis.receipt.json
```

Options:

| Option | Meaning |
|---|---|
| `RECEIPT` | Input `.json` file: top-level `qat-aegis.bundle/1` or bare `qat-aegis.receipt/1`. Wrapper/nested bundles are not searched. |
| `[OUTPUT]`, `-o/--output PATH` | Optional output path. Default is stdout. Refuses to overwrite the input path. Parent directories are created only after conversion succeeds. |
| `--qat-bin PATH` | QAT CLI used for verification. Otherwise `QAT_BIN`, then repo `target/{debug,release}/qat[.exe]`, then `qat` on `PATH`. An explicitly supplied missing path is an error. |
| `--public-key HEX` | 64-hex ledger public-key pin passed to `qat aegis verify`. Requires a complete bundle and the external verifier. Cannot be combined with `--no-verify`. |
| `--traceparent VALUE` | Optional W3C `traceparent` v00 value. Its trace-id becomes this span's `traceId`; its parent-id becomes `parentSpanId`; the Aegis span id remains deterministic from the receipt id. |
| `--no-verify` | Skip the external verifier; still run structural and derived-hash checks; emit `verification.status: "structural_only"`, `tamper.check: "not_run"`. |
| `--require-verify` | Fail if the external verifier is unavailable or the input is a bare receipt. Cannot be combined with `--no-verify`. |
| `--version` | Print `qat-otel 0.1.0`. |

Exit status is `0` only after successful validation, verification (or explicit
structural-only fallback), and output. Malformed JSON, duplicate keys,
`NaN`/`Infinity`, unsupported/missing schema, structural or derived-hash
inconsistency, invalid `--traceparent`/`--public-key`, verifier rejection,
unavailable required verifier, and output errors exit nonzero with a
diagnostic on stderr. No JSON is written to stdout or the output path on
failure. No network access is performed.

## Input and digest convention

Accepted top-level shapes:

- `qat-aegis.bundle/1` with a `receipt` object, tree manifests, Sijill proof,
  and ledger anchors (the tracked fixtures are complete bundles).
- `qat-aegis.receipt/1` directly (a bare receipt). Receipt fields
  `before_root` / `after_root` are optional here and emitted only when present;
  the bundle path requires them and also checks tree roots and ledger anchors.

`qat.aegis.receipt.digest.sha256` is the SHA-256 of the **entire raw input file
bytes** (same convention as `receipt_digest` in `tools/qat-intoto`), and
`qat.aegis.receipt.digest.bytes` is the raw byte length. This commits exact
formatting and, for a bundle, the full bundle file. The Aegis content id is a
different value carried separately as `qat.aegis.receipt.id`. A bare receipt or
a re-serialized bundle therefore changes the input digest while keeping the
trace/span ids derived from `receipt.id` stable.

### Structural and derived-hash checks (always run)

1. Strict JSON and structure: UTF-8, no duplicate keys, no `NaN`/`Infinity`,
   top-level object, supported schema, required mappings/types.
2. Basic derived hashes (mirroring the documented Aegis derivations):
   - `receipt-id`: `sha256("qat-aegis/receipt/v1\n" + canonical_json(receipt without id))`;
   - `policy-hash`: domain `qat-aegis/policy/v1`;
   - `effect-root`: domain `qat-aegis/effects/v1`;
   - for bundles only: `tree-roots` with domain `qat-aegis/tree/v1` and
     `ledger-anchor-consistency` (key matches proof key, ledger proof head
     matches proof snapshot head and decision node id).
3. Exported enum/token fields are checked to be short lowercase tokens, never
   copied free text.

These checks do **not** verify Sijill signatures, tree-diff recomputation,
policy re-evaluation, effect-node bindings, or commit consistency. Those are
done by `qat aegis verify --json`.

### External verifier (`qat aegis verify --json`)

For a complete bundle by default:

1. Resolve the local QAT CLI (`--qat-bin`, `QAT_BIN`, repo
   `target/{debug,release}/qat[.exe]`, then `qat` on `PATH`).
2. If found, run `qat aegis verify --json [--public-key HEX] BUNDLE`. Conversion
   fails closed (exit 1, no JSON) on a nonzero exit, invalid report schema,
   `valid != true`, nonempty `issues`, any failed check, or a
   `receipt_id`/`proof_head`/`key_pinned`/`verification_mode` mismatch.
3. If no verifier is found and `--require-verify` is not passed, conversion
   continues with `structural_only` and `tamper.check: "not_run"`; this is
   visible in the exported attributes. Pass `--require-verify` to require the
   external check.
4. `--no-verify` explicitly skips the external verifier while still running
   all structural checks.

On a successful verifier run the span carries
`verification.status: "verified"`, `verification.method: "qat aegis verify --json"`,
`verification.mode: "self-consistent"` or `"pinned"`,
`verification.key_pinned`, `verification.checks_passed`,
`verification.checks_total`, and `tamper.check: "passed"`. Even `"pinned"`
establishes only possession of the pinned key, not the signer's real-world
identity or honesty; without a pin the verification is self-consistent only.

## Deterministic trace and span ids

One span is emitted per receipt:

- `traceId` = first 32 hex characters of
  `SHA-256("qat-otel/trace-id/v1\n" + receipt.id)` (128-bit, lowercase,
  nonzero).
- `spanId` = first 16 hex characters of
  `SHA-256("qat-otel/span-id/v1\n" + receipt.id)` (64-bit, lowercase,
  nonzero).
- If a candidate were all zero (practically unreachable), the derivation
  appends `\n1`, `\n2`, … to the seed and retries until nonzero.
- With `--traceparent`, the supplied trace-id becomes `traceId` and the
  supplied parent-id becomes `parentSpanId`; the Aegis `spanId` remains
  derived from `receipt.id`. If it collides with the supplied parent span id,
  it is re-derived with domain `qat-otel/span-id/v1/parent-collision`.
- `--traceparent` strictly accepts W3C version `00` only:
  `00-<32 lowercase hex trace-id>-<16 lowercase hex parent-id>-<2 lowercase hex flags>`,
  with nonzero trace-id and parent-id. Uppercase, other versions, wrong
  lengths, and extra fields are rejected. The trace-flags byte is validated
  but is not emitted as an OTLP `flags` field.

Examples (receipt id → trace id / span id):

| Receipt | `traceId` | `spanId` |
|---|---|---|
| `allowed` (`588d0083…d2bf`) | `ba1073121a3dc4f882fdc5988f19d61b` | `d401a6bc81c9d1e0` |
| `blocked` (`c5f31c5e…80d8`) | `c123aa932512a98b4e33a087c86e42ed` | `3739372574a8503c` |

The trace id is derived from the receipt id alone, so the same receipt yields
the same ids whether converted from a bundle or as a bare receipt. Stable trace
ids are lookup keys and could be linkable; use `--traceparent` to place the
span inside an existing trace, or re-map downstream if linkability matters.

## Output shape

Top-level is a minimal OTLP/JSON-shaped `resourceSpans` object. Span and
resource attributes are all `qat.*`; integers use OTLP/JSON `intValue` strings.
See `examples/allowed.otel.json` and `examples/blocked.otel.json` for complete
documents. Abridged example:

```json
{
  "resourceSpans": [
    {
      "resource": {
        "attributes": [
          { "key": "qat.aegis.resource.service", "value": { "stringValue": "qat-aegis" } },
          { "key": "qat.aegis.bridge.name", "value": { "stringValue": "qat-otel" } },
          { "key": "qat.aegis.bridge.version", "value": { "stringValue": "0.1.0" } },
          { "key": "qat.aegis.bridge.experimental", "value": { "boolValue": true } }
        ]
      },
      "scopeSpans": [
        {
          "scope": { "name": "qat-otel", "version": "0.1.0" },
          "spans": [
            {
              "traceId": "ba1073121a3dc4f882fdc5988f19d61b",
              "spanId": "d401a6bc81c9d1e0",
              "name": "qat.aegis.effect",
              "kind": 1,
              "attributes": [
                { "key": "qat.aegis.schema", "value": { "stringValue": "qat-aegis.bundle/1" } },
                { "key": "qat.aegis.receipt.id", "value": { "stringValue": "588d0083…" } },
                { "key": "qat.aegis.receipt.digest.sha256", "value": { "stringValue": "56bcb003…" } },
                { "key": "qat.aegis.decision.outcome", "value": { "stringValue": "allow" } },
                { "key": "qat.aegis.verification.status", "value": { "stringValue": "verified" } },
                { "key": "qat.aegis.tamper.check", "value": { "stringValue": "passed" } },
                { "key": "qat.aegis.span.timestamps", "value": { "stringValue": "omitted" } }
              ],
              "status": { "code": 1 }
            }
          ]
        }
      ]
    }
  ]
}
```

`kind: 1` is internal; `status.code: 1` means the receipt was validated and
exported, **not** that the policy verdict was allow. The policy verdict is in
`qat.aegis.decision.outcome` / `qat.aegis.commit.status`. No
`startTimeUnixNano` or `endTimeUnixNano` fields are emitted.

### Attribute reference

All keys below are experimental QAT attributes (`qat.*`), not OpenTelemetry
semantic conventions.

| Attribute | OTLP JSON value | Presence / source |
|---|---|---|
| `qat.aegis.schema` | string | Input top-level schema (`bundle/1` or `receipt/1`). |
| `qat.aegis.receipt.schema` | string | `receipt.schema` (fixed `qat-aegis.receipt/1`). |
| `qat.aegis.receipt.id` | string | `receipt.id`, the QAT content id. |
| `qat.aegis.receipt.digest.sha256` | string | SHA-256 of raw input file bytes. |
| `qat.aegis.receipt.digest.bytes` | int (string) | Raw input byte length. |
| `qat.aegis.policy.digest.sha256` | string | `receipt.policy_hash`. |
| `qat.aegis.effect.root.sha256` | string | `receipt.effect_root`. |
| `qat.aegis.tree.before.root.sha256` | string | Only if `receipt.before_root` is present. |
| `qat.aegis.tree.after.root.sha256` | string | Only if `receipt.after_root` is present. |
| `qat.aegis.decision.outcome` | string | `decision.outcome` (safe token, e.g. `allow`/`block`). |
| `qat.aegis.commit.status` | string | Only if present (`committed`, `rolled_back`, …). |
| `qat.aegis.commit.requested` | bool | Only if present. |
| `qat.aegis.commit.files_written` | int (string) | Only if present. |
| `qat.aegis.commit.files_deleted` | int (string) | Only if present. |
| `qat.aegis.commit.post_matches_after` | bool | Only if present. |
| `qat.aegis.execution.exit_code` | int (string) | Only if present and non-null. |
| `qat.aegis.execution.timed_out` | bool | Only if present. |
| `qat.aegis.execution.duration_ms` | int (string) | Only if present (recorded metadata, not trusted time). |
| `qat.aegis.confinement.backend` | string | Only if present (safe token). |
| `qat.aegis.confinement.enforced` | bool | Only if present. |
| `qat.aegis.confinement.denial_reporting` | bool | Only if present. |
| `qat.aegis.receipt.created_at_us` | int (string) | Only if present (recorded receipt metadata, not trusted time). |
| `qat.aegis.bundle.proof_head` | string | Bundle only, from `ledger.proof_head`. |
| `qat.aegis.verification.status` | string | `verified` or `structural_only`. |
| `qat.aegis.verification.method` | string | `qat aegis verify --json` or `structural_hash_checks`. |
| `qat.aegis.verification.mode` | string | `self-consistent` or `pinned`; only when verified. |
| `qat.aegis.verification.key_pinned` | bool | Only when verified. |
| `qat.aegis.verification.checks_passed` | int (string) | Only when verified. |
| `qat.aegis.verification.checks_total` | int (string) | Only when verified. |
| `qat.aegis.tamper.check` | string | `passed` when QAT verified, else `not_run`. |
| `qat.aegis.time.trust` | string | Constant `recorder_reported_not_trusted`. |
| `qat.aegis.span.timestamps` | string | Constant `omitted`. |
| `qat.aegis.trace.context` | string | `derived_root` or `caller_traceparent`. |

Resource attributes: `qat.aegis.resource.service` (`qat-aegis`),
`qat.aegis.bridge.name` (`qat-otel`), `qat.aegis.bridge.version` (`0.1.0`),
`qat.aegis.bridge.experimental` (`true`).

## Data minimisation and redaction

The converter copies an allowlisted projection only. It never copies:

- free-text `actor`, `operation.program`, `workspace.label`, policy fields;
- effect `path`, previews, effect-level hashes/reasons, or tree/manifest files;
- `confinement.notes` (the tracked fixture's notes contain a local home path)
  or other free-text notes;
- `execution.stdout_preview` / `stderr_preview`, raw stdout/stderr, or sandbox
  denial details;
- `decision.reasons` strings;
- `authorization` / `attestation` objects or appraisal details;
- the input filename/path or absolute repository paths.

Values that are exported as enums/status/backend tokens must match a short
lowercase token pattern; free text in those positions fails structural
validation instead of being emitted. Synthetic tests inject private paths and
note markers into actor, program, workspace label, effect path/previews,
execution previews, decision reasons, policy id, confinement notes, and
unknown fields, and assert none appear in the output.

Because the raw-input digest covers the whole file, it still commits unexported
bytes, and deterministic trace/span ids are stable across conversions.

## Tests

```powershell
python -m unittest discover -s tools/qat-otel/tests -v
```

The suite covers:

- verified real `allowed`/`blocked` fixtures, exact attributes, ids, absence of
  invented timestamps, and redaction of the tracked fixture's notes/previews;
- `--no-verify` and bare-receipt structural-only paths, optional roots;
- synthetic bare receipt with private paths/notes injected throughout, all
  absent from output;
- deterministic byte-for-byte output and whitespace-independent trace/span ids;
- `--traceparent` override and malformed traceparent rejection;
- strict JSON/schema refusal (duplicate keys, `NaN`/`Infinity`, invalid UTF-8,
  unknown schema, missing receipt);
- derived-hash/ledger/tree tamper refusal;
- pinned-key verifier mode, option conflicts, and tampered-proof rejection by
  the real QAT verifier;
- missing-verifier structural fallback, `--require-verify`, and the rule that
  an explicit `--public-key` pin requires the external verifier;
- nonzero/deterministic id derivation, including a zero-filled seed;
- CLI output-file success, stdout-empty behavior, partial-output refusal, and
  version output.

Verifier-dependent tests skip when no local QAT binary is built; structural
tests still run. On the development host all 16 tests passed with
`target/debug/qat.exe`.

## Limits and what is not claimed

- No OTLP transport/auth/collector test; no SDK, resource detection, batching,
  retry, sampling, or schema URL. The document is shaped JSON only.
- No OpenTelemetry GenAI semantic-convention conformance, no `gen_ai.*`
  attributes, no model/tool/agent semantics, no span events or links.
- One span per receipt; no one-span-per-effect or multi-transaction DAG.
- No trusted span timestamps; recorded time metadata is carried as attributes.
- No independent corroboration: telemetry is self-reported by the producer and
  is not evidence above the underlying Aegis receipt.
- Structural-only conversion is not tamper verification; only a successful
  external `qat aegis verify` run sets `verification.status: "verified"` and
  `tamper.check: "passed"`. Unpinned verification is self-consistent only.
- Confinement fields are the recorder's report, not hardware attestation.
- Not a change to `ROADMAP.md` or the claims registers; integration and any
  roadmap status update are separate repository changes.
