# QAT Aegis → in-toto Statement-shaped bridge (hardened prototype)

A small Python 3 standard-library CLI that maps an existing QAT Aegis evidence
bundle (`qat-aegis.bundle/1`) to an **unsigned, in-toto Statement v1-shaped
JSON document** with a custom, local QAT predicate.

## Scope and non-claims

- This is an **unsigned Statement-shaped JSON mapping**, **NOT an official
  in-toto attestation**, **NOT artifact provenance**, and **NOT an independent
  audit**. It has not been validated with upstream in-toto, SLSA or Sigstore
  tooling. No conformance or upstream interoperability is claimed.
- The output is **unsigned JSON**: anyone can edit `verification.status`,
  `checks`, receipt fields, or evidence boundaries after emission. It is not a
  DSSE envelope, Sigstore bundle, Rekor/transparency-log entry, or trusted
  timestamp. Signing is a separate, unimplemented step.
- There is **no bare `"verified"` status**. Statuses are scoped:
  `self_consistent_local_verifier`, `pinned_local_verifier`, or `not_run`.
  `pinned_local_verifier` only means a local verifier run whose executable
  SHA-256 and ledger public key were both explicitly pinned by the caller; it
  is not an audit and does not prove the signer's real-world identity.
- Without a `--verifier-sha256` pin, the local verifier lookup can be poisoned
  (for example `QAT_BIN` or `target/debug/qat`). Provenance is recorded after
  the fact for inspection, but the result is only a self-consistent local-tool
  result, **not cryptographic verification or an independent audit**.
- Without a `--public-key` pin, the ledger key is taken from the bundle; the
  proof is self-consistent, not identity-pinned.
- Aegis v0 covers file-content effects only. Metadata, alternate data streams,
  network, process, messages, payments and computer-use effects are outside the
  covered effect set. Previews, raw stdout/stderr and free-text confinement
  notes are omitted from this predicate. The raw input digest still commits
  the full source bytes.

All limitations are repeated inside `predicate.evidence_boundary`, with
conditional text for pinned/unpinned verifier, pinned/unpinned ledger key,
skipped verification, nested wrappers, and optional authorization/attestation
bindings.

## Files

- `aegis_to_intoto.py` — converter CLI (stdlib only).
- `tests/test_aegis_to_intoto.py` — `unittest` suite using real tracked Aegis
  fixtures, the existing QAT verifier, and throwaway fake verifiers for
  negative report-gating tests.
- `examples/allowed.intoto.json` — regenerated hardened sample for
  `examples/aegis-demo/allowed.aegis.json`.

The predicate type is
`https://qat.steadywrk.app/attestation/aegis-receipt/v2` and the mapping schema
is `qat.aegis-receipt-predicate.v2` (revised because digest, status and
verifier-provenance semantics changed). These identifiers are local prototype
labels, not registered standards.

## Usage

```powershell
# default local verifier; emit self_consistent_local_verifier (never bare "verified")
python tools/qat-intoto/aegis_to_intoto.py examples/aegis-demo/allowed.aegis.json

# write to a file (positional OUTPUT or -o/--output; stdout stays empty)
python tools/qat-intoto/aegis_to_intoto.py examples/aegis-demo/allowed.aegis.json `
  --output tools/qat-intoto/examples/allowed.intoto.json

# explicit pins: verifier binary SHA-256 only (ledger key still embedded)
$qatSha = (Get-FileHash target/debug/qat.exe -Algorithm SHA256).Hash.ToLower()
python tools/qat-intoto/aegis_to_intoto.py examples/aegis-demo/allowed.aegis.json `
  --verifier-sha256 $qatSha

# both explicit pins -> scoped pinned_local_verifier (still unsigned/local, not an audit)
python tools/qat-intoto/aegis_to_intoto.py examples/aegis-demo/allowed.aegis.json `
  --verifier-sha256 $qatSha `
  --public-key cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373

# explicit non-default downgrade: no external verifier, status=not_run
python tools/qat-intoto/aegis_to_intoto.py examples/aegis-demo/allowed.aegis.json --no-verify
```

Options:

| Option | Meaning |
|---|---|
| `RECEIPT` | Input `.aegis.json` bundle or a JSON wrapper containing one. |
| `[OUTPUT]`, `-o/--output PATH` | Optional output path; default stdout. Refuses to overwrite the input path. Parent directories are created only after successful conversion. |
| `--qat-bin PATH` | Verifier path or name. Otherwise `QAT_BIN`, repo `target/{debug,release}/qat[.exe]`, then `PATH`. Selecting a path does **not** pin executable content. |
| `--verifier-sha256 HEX` (alias `--qat-sha256`) | Expected 64-hex SHA-256 of the verifier executable. A mismatch refuses conversion before executing it. Enables `pinned_local_verifier` only when `--public-key` is also supplied and qat reports the ledger key pinned. |
| `--public-key HEX` | Ledger public-key pin passed to `qat aegis verify`. Pins the ledger key, not the verifier executable. |
| `--subject-name NAME` | Override the raw-input subject name (default: input file basename). |
| `--no-verify` | Skip the external verifier; emit `status=not_run` after Python preflight checks only. Cannot be combined with either pin. |

Exit status is `0` only after successful validation, verification (unless
`--no-verify`) and output. Malformed JSON, unsupported/missing bundle schema,
inconsistent derived hashes, any verifier rejection, missing/extra/duplicate
check IDs, verifier hash-pin mismatch, binary change during execution, or an
input change during conversion exit nonzero with a diagnostic on stderr and no
output. No network access is performed.

## Verification gate and provenance

### Mandatory verifier check IDs

Inspection of real QAT 3.0.0 `qat aegis verify --json` reports shows 14 base
check IDs (plus optional binding checks). A local-verifier status is allowed
only if the report has schema `qat-aegis-verify-report/1`, `valid: true`, empty
`issues`, all checks `ok: true` with non-empty detail, matching `receipt_id`
and `proof_head`, and the **exact mandatory set and count** (no missing, extra
or duplicate IDs):

```
proof, ledger-public-key, schemas, receipt-id, tree-roots, effect-diff,
policy-hash, policy-verdict, effect-root, effect-nodes, transaction-node,
decision-node, ledger-anchors, commit-consistency
```

`authorization-binding` is additionally required when `receipt.authorization`
is present; `attestation-binding` is additionally required when
`receipt.attestation` is present. Tests show a fake report with one arbitrary
`ok` check, a missing `proof`/`commit-consistency`, an unknown check, or a
duplicate check is rejected. A poisoned verifier could still fabricate a full
passing report when unpinned; that is why unpinned runs never get a bare
verified claim.

### Verifier provenance

Every local-verifier run records under `predicate.verification.verifier`:

- `resolved_path` and `path_scope`: repo-relative path when the executable is
  inside this repository (avoids leaking the workstation's checkout root into
  public output), otherwise the resolved absolute path;
- `resolved_absolute_path_sha256`: SHA-256 of the canonical absolute path;
- `selection`: `explicit --qat-bin`, `env:QAT_BIN`, `repo:target/...`, or
  `PATH`;
- `binary_sha256`: SHA-256 of the executable; hashed before execution (pin
  check) and re-hashed after verification/version calls; a change fails closed;
- `version` from `qat --version` when available, plus `version_source`; if
  unavailable, `version: null` and `version_error`;
- `pinned` and, only when explicitly pinned, `pin_sha256`.

`resolved_path` is informational provenance, not a trust anchor. The content
pin is `binary_sha256`.

### Status scope

| `verification.status` | When | What it does and does not mean |
|---|---|---|
| `self_consistent_local_verifier` | Local verifier report passed the exact gate, but verifier executable and/or ledger key were not both explicitly pinned | Scoped local-tool result. If verifier unpinned, a poisoned local verifier could forge it; if ledger key unpinned, self-consistent only. Not cryptographic verification without pins; not an independent audit. |
| `pinned_local_verifier` | Exact gate passed, `--verifier-sha256` matched `binary_sha256`, and `--public-key` yielded qat `key_pinned: true` | A local tool pass under caller-supplied verifier and ledger-key pins. Still unsigned output, not an independent audit, hardware attestation, or proof of real-world signer identity. |
| `not_run` | `--no-verify` | No verifier report and no cryptographic verification. Python structural/hash checks are a non-authoritative preflight mirror, not the QAT verifier's canonicalizer. |

Both local statuses set `scope: "local_verifier_report_not_independent_audit"`,
`signed: false`, `independent_audit: false`. The report field from qat is
renamed `verifier_report_valid` (there is no overall `valid` field claiming the
statement is valid). `key_pinned` / `verification_mode` refer to the ledger key
pin only; `verifier_pinned` and `verifier.pinned` refer to the executable hash
pin.

## Input, nested wrappers, and digest semantics

`sha256` commitments are kept distinct and never overloaded as a "receipt
digest" (the Aegis content id is `predicate.receipt.id`):

- `input_raw_sha256` / `input_raw_size`: SHA-256 and size of the **entire raw
  input file**. `subject[0]` carries this name and digest. For nested wrappers
  it commits unverified wrapper siblings too.
- `verified_object_sha256` / `verified_object_size` / `verified_object_encoding`:
  SHA-256, size and encoding of the **exact bundle bytes passed to the QAT
  verifier**. For a top-level bundle this is the raw input file bytes
  (`raw_input_file_bytes`). For a nested bundle this is deterministic canonical
  JSON of the located bundle (`canonical_json_utf8_lf`: UTF-8, sorted keys,
  compact separators, trailing LF), written to a private temporary file and
  removed afterward.
- For nested inputs, `subject[1]` is added with name `<subject>#<json_pointer>`
  and digest `verified_object_sha256`, binding the verified extracted object.
  Wrapper siblings are not verified. Changing only a wrapper sibling changes
  `input_raw_sha256`/`subject[0]` but not `verified_object_sha256`/`subject[1]`,
  the receipt id, or the local verifier result.
- `extraction` records `bundle_schema`, `json_pointer`, and `nested`.
- `verified_object_sha256` for top-level includes any formatting/whitespace in
  the raw file; for nested it is the canonical extracted serialization, not a
  byte-range slice of the raw wrapper.

Only a complete `qat-aegis.bundle/1` object (receipt, trees, proof, ledger
anchors) is accepted. `locate_bundle` recursively searches wrapper objects and
arrays, stops at the first candidate per branch, reports the JSON Pointer, and
rejects multiple candidates as ambiguous.

## Output shape (abridged)

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    { "name": "allowed.aegis.json", "digest": { "sha256": "<input_raw_sha256>" } }
  ],
  "predicateType": "https://qat.steadywrk.app/attestation/aegis-receipt/v2",
  "predicate": {
    "schema": "qat.aegis-receipt-predicate.v2",
    "document": {
      "kind": "unsigned_statement_shaped_evidence_mapping",
      "signed": false,
      "official_in_toto_attestation": false
    },
    "input_raw_sha256": "...",
    "input_raw_size": 34336,
    "verified_object_sha256": "...",
    "verified_object_size": 34336,
    "verified_object_encoding": "raw_input_file_bytes",
    "extraction": { "bundle_schema": "qat-aegis.bundle/1", "json_pointer": "", "nested": false },
    "receipt": { "...fields present in the receipt..." : "..." },
    "bundle": { "proof": { "...selected fields..." : "..." }, "ledger": { "...": "..." } },
    "verification": {
      "status": "self_consistent_local_verifier",
      "scope": "local_verifier_report_not_independent_audit",
      "signed": false,
      "independent_audit": false,
      "method": "qat aegis verify --json",
      "report_schema": "qat-aegis-verify-report/1",
      "verifier_report_valid": true,
      "verification_mode": "self-consistent",
      "key_pinned": false,
      "verifier_pinned": false,
      "verifier": {
        "resolved_path": "target/debug/qat.exe",
        "path_scope": "repo-relative",
        "resolved_absolute_path_sha256": "...",
        "selection": "repo:target/debug/qat.exe",
        "binary_sha256": "...",
        "version": "qat 3.0.0",
        "version_source": "qat --version",
        "pinned": false
      },
      "checks_exact_match": true,
      "mandatory_checks": ["..."],
      "basic_checks": ["..."],
      "checks": [{ "id": "proof", "ok": true, "detail": "..." }]
    },
    "evidence_boundary": { "summary": "...", "limitations": ["..."] }
  }
}
```

## Extraction rules

- Receipt: `schema`, `id`, `created_at_us`, `actor`, `operation`, `workspace`,
  `policy` (known fields), `policy_hash`, `confinement` (structured fields
  only), `before_root`, `after_root`, `effects`, `effect_root`, `execution`,
  `decision`, `commit`, plus optional `authorization` and `attestation`
  summaries only when present.
- `confinement`: only `backend`, `enforced`, `policy_id`, `denial_reporting`,
  and optional measured fields `report_schema`, `landlock_abi`, `seccomp`,
  `bpf_lsm`, `cgroup`, `appcontainer_sid`. Free-text `notes` are never copied
  because they can include local workstation paths or user names.
- `effects[]`: `kind`, `path`, `before`, `after`, `bytes_changed`, `allowed`,
  `reasons`; `before`/`after` keep `sha256`, `blake3`, `bytes` and explicit
  nulls. Preview strings are omitted.
- `execution`: exit/timed_out/duration, stdout/stderr digests and byte counts,
  `sandbox_denials`; previews omitted.
- `commit`: `requested`, `status`, `files_written`, `files_deleted`, plus
  optional `post_root`, `post_matches_after`, `error` only when present.
- `authorization`: hash commitment only; no token/passport validation.
- `attestation`: selected metadata/appraisal summary; raw token and claims are
  omitted.
- `bundle.proof` / `bundle.ledger`: selected proof/ledger anchor fields when
  present. No absent optional field is synthesized.

Rendering is deterministic for the same input, verifier, flags, and subject
name: fixed key order, two-space indented UTF-8 JSON, one trailing LF. Because
verifier provenance and check details are included, rebuilding or changing the
verifier changes emitted bytes.

## Fixture and example evidence

Tracked fixture: `examples/aegis-demo/allowed.aegis.json` (34,336 bytes),
SHA-256 `56bcb003be3602aeb8bec66f97ab792d427f9a633725ff6121f8583c1577ca42`,
receipt id `588d0083fc89d68c780144e2506ef6f0bdc636e5610b61a76e9dc5952958d2bf`.

Regenerated sample: `examples/allowed.intoto.json` (12,721 bytes, SHA-256
`52ae8cb4582818a35ac69f13d19100f6d863c12c51d1d6eba72c45adf9373253`) using
the default local lookup:

```powershell
python tools/qat-intoto/aegis_to_intoto.py examples/aegis-demo/allowed.aegis.json `
  --output tools/qat-intoto/examples/allowed.intoto.json
```

The sample records `status: self_consistent_local_verifier`, unpinned verifier
provenance with repo-relative resolved path, binary SHA-256 and `qat 3.0.0`,
no confinement notes, and no private workstation paths. It is not signed and
does not claim validation.

Other tracked fixtures exercised: `examples/aegis-demo/blocked.aegis.json`,
`docs/wasm/sample-bound.aegis.json` (15 checks including
`authorization-binding`), `docs/wasm/sample-tampered.aegis.json` (refused).

## Tests

```powershell
python -m unittest discover -s tools\qat-intoto\tests -v
```

Result: **21 tests, OK (4.624s)**. Coverage includes exact mandatory check-ID
gate (missing/unknown/duplicate rejected; authorization-binding required when
present), throwaway fake verifier minimal-report rejection and scoped unpinned
provenance, verifier SHA-256 pin mismatch refusal, real verifier dual-pin
status `pinned_local_verifier`, raw vs verified digests for top-level and
nested wrappers (including wrapper-sibling-only mutation), deterministic
output across cwd/output modes, malformed JSON refusal, tracked tampered and
signature-flipped bundle refusal, privacy-safe confinement extraction,
`--no-verify` scoped status, wrong ledger pin rejection, output overwrite
refusal and ambiguous nested candidates.

## Signing is a separate step

This tool stops at deterministic, unsigned serialization of the
Statement-shaped JSON. It does not sign, wrap in DSSE, create Sigstore
bundles, or submit to a transparency log. A real consumer must not trust
mutable unsigned fields or unverified wrapper siblings; it should fetch the
raw bundle, obtain verifier and ledger-key pins out of band, and re-verify.
