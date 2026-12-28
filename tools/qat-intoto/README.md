# QAT Aegis → in-toto Statement-shaped bridge (prototype)

A small, Python 3 standard-library CLI that maps an existing QAT Aegis evidence
bundle (`qat-aegis.bundle/1`) to an **in-toto Statement v1-shaped JSON
document** with a custom QAT predicate type.

## Scope and non-claims

**Read this first.**

- This is a **Statement-shaped JSON mapping**, **NOT an official in-toto
  attestation**. It has not been validated with upstream in-toto, SLSA or
  Sigstore tooling. No conformance or upstream interoperability is claimed.
- The output is **unsigned**. It is not a DSSE envelope, not a Sigstore bundle,
  not a Rekor/transparency-log entry, and contains no trusted timestamp.
  Signing the serialized statement is a separate, unimplemented step.
- The Aegis verifier trusts the recorder. A compromised host or recorder can
  produce self-consistent evidence that does not reflect actual effects.
  Verification without an out-of-band public-key pin (`verification_mode:
  "self-consistent"`) checks the ledger signature against the key embedded in
  the same bundle; it does not establish signer identity or external witness.
- Aegis v0 covers file-content effects only. Metadata, alternate data streams,
  network, process, message, payment and computer-use effects are outside the
  covered effect set. This mapping omits display previews and raw command
  output on purpose; the raw input bytes remain committed by digest.
- The predicate type URI
  `https://qat.steadywrk.app/attestation/aegis-receipt/v1` and predicate schema
  `qat.aegis-receipt-predicate.v1` identify this prototype mapping only. They
  are not registered standards.

These boundaries are repeated inside every emitted document under
`predicate.evidence_boundary`, with conditional limitations added when an
optional field such as `authorization`, `attestation`, a pinned key, or a
skipped verifier applies.

## Files

- `aegis_to_intoto.py` — the converter CLI (stdlib only).
- `tests/test_aegis_to_intoto.py` — `unittest` suite using real tracked Aegis
  fixtures and the existing built QAT verifier when present.
- `examples/allowed.intoto.json` — verified example output for
  `examples/aegis-demo/allowed.aegis.json`.

Inspected repository context: `docs/AEGIS_ARCHITECTURE.md`,
`docs/AEGIS_CLAIMS.md`, `docs/AEGIS.md`, `docs/ATTESTATION_BINDING.md`, the
Aegis receipt/verifier code in `crates/qat-aegis`, and tracked bundle fixtures
in `examples/aegis-demo/` and `docs/wasm/`.

## Usage

Run from the repository root (PowerShell or bash):

```powershell
# verify with the existing local verifier, print Statement-shaped JSON to stdout
python tools/qat-intoto/aegis_to_intoto.py examples/aegis-demo/allowed.aegis.json

# write to a file (positional OUTPUT or -o/--output; stdout stays empty)
python tools/qat-intoto/aegis_to_intoto.py examples/aegis-demo/allowed.aegis.json `
  --output tools/qat-intoto/examples/allowed.intoto.json

# pin the ledger public key for an identity-pinned self-consistency check
python tools/qat-intoto/aegis_to_intoto.py examples/aegis-demo/allowed.aegis.json `
  --public-key cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373

# explicit non-default downgrade: no external QAT verifier, marked not_run
python tools/qat-intoto/aegis_to_intoto.py examples/aegis-demo/allowed.aegis.json --no-verify
```

Options:

| Option | Meaning |
|---|---|
| `RECEIPT` | Input `.aegis.json` file (or a JSON wrapper containing one). |
| `[OUTPUT]`, `-o/--output PATH` | Optional output path. Default is stdout. Refuses to overwrite the input path. Creates parent directories only after a successful conversion. |
| `--qat-bin PATH` | QAT CLI to run. Otherwise uses `QAT_BIN`, then repo `target/{debug,release}/qat[.exe]`, then `qat` on `PATH`. An explicitly supplied missing verifier is an error. |
| `--public-key HEX` | Passes a ledger public-key pin to `qat aegis verify`; reflected as `pinned` / `key_pinned: true`. Cannot be combined with `--no-verify`. |
| `--subject-name NAME` | Override the in-toto subject name. Default is the input file's basename. |
| `--no-verify` | Skip the external QAT verifier and emit `verification.status: "not_run"`. Structural/hash checks still run, and the evidence boundary states that signatures, verdict and commit consistency were not checked. |

Exit status is `0` only after successful validation, verification (unless
`--no-verify`), and output. Malformed JSON, unsupported/missing bundle schema,
inconsistent derived hashes, verifier failure, and output errors exit nonzero
with a diagnostic on stderr and no Statement written to stdout or the output
path. No network access is performed.

## Input, nested bundles, and raw-byte digest

The converter expects a complete `qat-aegis.bundle/1` object (receipt, before
and after tree manifests, Sijill proof, ledger anchors). A bare receipt without
the evidence bundle is not enough for verification and is refused.

An Aegis bundle may be top-level or nested inside wrapper objects/arrays. The
converter recursively locates objects with `schema == "qat-aegis.bundle/1"` and
a `receipt` object, stops descending at a candidate, and reports its JSON
Pointer (for example `/evidence/1/aegis`). Multiple candidates are rejected as
ambiguous. A top-level bundle is verified directly from the input file; a
nested bundle is serialized to a private temporary file for verification and
that temporary directory is removed immediately afterward. Wrapper siblings
are not interpreted.

`sha256` is computed over the **entire raw input file bytes**, so for a nested
bundle it also commits wrapper metadata and formatting. Both
`subject[0].digest.sha256` and `predicate.receipt_digest.sha256` carry this
value. The Aegis receipt content id is a different value, carried separately at
`predicate.receipt.id`. The subject `name` is informational metadata, not an
identity proof; the digest is the binding.

## Verification performed

1. **Strict JSON and structure (Python):** UTF-8 decoding, duplicate-key and
   `NaN`/`Infinity` rejection, required bundle/receipt members and types,
   optional `authorization`/`attestation` type if present.
2. **Basic derived-hash checks (Python):**
   - `bundle-schema` and `receipt-schema`;
   - `receipt-id`: `sha256("qat-aegis/receipt/v1\n" + canonical_json(receipt without id))`;
   - `policy-hash`: domain `qat-aegis/policy/v1`;
   - `effect-root`: domain `qat-aegis/effects/v1`;
   - `tree-roots`: domain `qat-aegis/tree/v1` for both manifests;
   - `ledger-anchor-consistency`: ledger key equals proof key, proof head equals
     snapshot head and decision node id.
3. **Existing QAT verifier (default):** runs
   `<qat> aegis verify --json [--public-key HEX] <input-or-temp-bundle>` and
   requires exit 0, a parsed `qat-aegis-verify-report/1` report, `valid: true`,
   empty `issues`, all checks `ok: true`, and report `receipt_id`/`proof_head`
   equal to the bundle fields. Its check list is copied into the predicate under
   `predicate.verification.checks`; command paths and verifier binary metadata
   are not copied.

With no key pin, QAT reports `verification_mode: "self-consistent"`; the
statement repeats that limitation. With `--public-key`, it reports `"pinned"`.
`--no-verify` omits `valid` and verifier checks and records
`verification.status: "not_run"`; it is intended only for environments where
the compiled QAT verifier is unavailable, not as a normal evidence path.

## Output shape

Top-level keys are always `_type`, `subject`, `predicateType`, `predicate`:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    { "name": "allowed.aegis.json", "digest": { "sha256": "<raw input SHA-256>" } }
  ],
  "predicateType": "https://qat.steadywrk.app/attestation/aegis-receipt/v1",
  "predicate": {
    "schema": "qat.aegis-receipt-predicate.v1",
    "receipt_digest": { "sha256": "<raw input SHA-256>" },
    "receipt_size": 34336,
    "extraction": {
      "bundle_schema": "qat-aegis.bundle/1",
      "json_pointer": "",
      "nested": false
    },
    "receipt": { "...fields actually present and covered by verification..." : "..." },
    "bundle": { "proof": { "...selected proof fields..." : "..." }, "ledger": { "...": "..." } },
    "verification": {
      "status": "verified",
      "method": "qat aegis verify --json",
      "report_schema": "qat-aegis-verify-report/1",
      "valid": true,
      "verification_mode": "self-consistent",
      "key_pinned": false,
      "basic_checks": ["..."],
      "checks": [{ "id": "proof", "ok": true, "detail": "..." }]
    },
    "evidence_boundary": { "summary": "...", "limitations": ["..."] }
  }
}
```

Extraction rules (see `extract_receipt`):

- Copied receipt fields: `schema`, `id`, `created_at_us`, `actor`, `operation`,
  `workspace`, `policy` (known policy fields), `policy_hash`, `confinement`
  (structured fields only; see below), `before_root`, `after_root`, `effects`,
  `effect_root`, `execution`, `decision`, `commit`.
- `confinement`: copies only structured fields — `backend`, `enforced`,
  `policy_id`, `denial_reporting`, and measured-evidence fields `report_schema`,
  `landlock_abi`, `seccomp`, `bpf_lsm`, `cgroup`, `appcontainer_sid` when
  present. Free-text `notes` are **never** copied to public statement output
  because QAT's `notes` can contain local workstation paths or user names.
- `effects[]`: copies `kind`, `path`, `before`, `after`, `bytes_changed`,
  `allowed`, `reasons`; `before`/`after` retain `sha256`, `blake3`, `bytes`
  (and keep explicit `null` for created/deleted sides). Preview strings are
  omitted.
- `execution`: copies `exit_code`, `timed_out`, `duration_ms`, stdout/stderr
  digests and byte counts, and `sandbox_denials`; preview fields are omitted.
- `commit`: copies `requested`, `status`, `files_written`, `files_deleted`, and
  optional `post_root`, `post_matches_after`, `error` **only when present**.
- `authorization`: included only if present, with schema/kind/algorithm/digest
  and optional `action_id`/`issuer` when present. A hash commitment only; no
  token or passport validation is claimed.
- `attestation`: included only if present, as a selected metadata/appraisal
  summary. The raw token (`evidence_base64`) and decoded `claims` are omitted.
- `bundle.proof`: selected `format`, `issued_at_us`, `ledger_public_key`,
  `snapshot_head`, `bundle_hash` when present. `bundle.ledger`: selected
  `public_key`, node ids, `effect_node_ids`, `proof_head` when present.
- No absent optional field is synthesized as `null`, empty, or `false`.

The mapping is deterministic for the same input, verifier result, and subject
name: fixed key order, two-space indented UTF-8 JSON, one trailing LF, no
timestamps or absolute paths generated at conversion time, no free-text
confinement notes, and no temporary names. Because verifier check details are
included, changing the QAT verifier build could change the emitted bytes even
for the same bundle.

## Fixture and example evidence

Tracked fixture used for the primary example:
`examples/aegis-demo/allowed.aegis.json` (34,336 bytes)

- raw SHA-256: `56bcb003be3602aeb8bec66f97ab792d427f9a633725ff6121f8583c1577ca42`
- Aegis receipt id: `588d0083fc89d68c780144e2506ef6f0bdc636e5610b61a76e9dc5952958d2bf`
- ledger public key: `cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373`
- existing verifier result: `valid=true`, 14 checks, `self-consistent` mode
  (4 Sijill records, proof head
  `706991ecdb53b51395ac1372cd085da151bb6278097839df4b6db25ce8862c89`)

Committed example output: `examples/allowed.intoto.json` (10,260 bytes,
SHA-256 `5a3a8a2d9fe352207ce1362873b8470119363d14c7958d62137c6cedc82bd081`),
produced with:

```powershell
python tools/qat-intoto/aegis_to_intoto.py examples/aegis-demo/allowed.aegis.json `
  --output tools/qat-intoto/examples/allowed.intoto.json
```

Other real tracked fixtures exercised by tests: `examples/aegis-demo/blocked.aegis.json`,
`docs/wasm/sample-bound.aegis.json` (authorization binding), and
`docs/wasm/sample-tampered.aegis.json` (must be refused). Tests also wrap a
real fixture in a nested object/array and mutate copies in temporary files.

## Tests

```powershell
python -m unittest discover -s tools\qat-intoto\tests -v
```

Result when authored against the session-start commit `033dcba` on Windows 11,
Python 3.12.10, with `target/debug/qat.exe` present: **18 tests, OK (1.775s)**.
Coverage includes:

- mapping the real allowed fixture end-to-end with `qat aegis verify`;
- exact byte determinism across working directories, positional output and
  `--output`, with LF-only output and no host paths;
- malformed JSON/empty/duplicate-key/`NaN` refusal with nonzero exit and no
  output file;
- rejection of the tracked tampered fixture and of a signature-flipped copy
  that passes Python checks but fails the real QAT verifier;
- raw-byte tamper sensitivity (trailing whitespace changes subject/receipt
  digest while the bundle still verifies), showing why the raw-byte digest is
  distinct from the semantic Aegis receipt id;
- nested bundle extraction from an object/array wrapper, raw wrapper digest,
  and refusal of a tampered nested receipt;
- absent optional fields omitted on the real blocked fixture, present
  authorization binding carried on the real bound fixture, no invented
  preview/attestation fields, and free-text confinement `notes` omitted even
  when they contain local paths; the committed example is also checked to be
  sanitized and to contain only structured confinement fields;
- public-key pin mode and wrong-pin failure, auto-detection, explicit
  `--no-verify` honest status, missing-verifier fail-closed behavior, output
  overwrite refusal, subject-name override, and unit checks for extraction and
  ambiguous nested candidates.

## Signing is a separate step

This tool stops at canonical, deterministic serialization of the Statement-
shaped JSON. It does **not** sign, wrap in DSSE, create a Sigstore bundle, or
submit to a transparency log. Any future signing step should operate on the
exact emitted statement bytes and define its own payload type, trust root and
verification policy; none of that is implemented or externally tested here.
