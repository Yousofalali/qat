# QAT Aegis -> unsigned COSE_Sign1-shaped hash envelope (experimental)

A Python 3 standard-library CLI that deterministically maps a QAT Aegis
bundle (`qat-aegis.bundle/1`) or bare receipt (`qat-aegis.receipt/1`) to a
COSE_Sign1-shaped / SCITT Signed Statement-shaped **unsigned commitment
envelope**.

## Scope and non-claims

> **This artifact is NOT a conformant SCITT Signed Statement, NOT an RFC 9943
> implementation, NOT an RFC 9597 CWT Claims profile implementation, and NOT an
> RFC 9995 conformant COSE hash envelope. It has NO issuer signature.**

- The outer structure follows the COSE_Sign1 / SCITT message shape: CBOR tag
  18 around `[protected bstr, unprotected map, payload bstr, signature bstr]`,
  with a protected CWT Claims header (label 15) and protected payload hash
  headers 258/259 using the RFC 9995 header numbers.
- The **payload** is the 32-byte SHA-256 digest of the canonical JSON
  serialization of the Aegis `receipt` object. Header `258` is `-16` (SHA-256);
  header `259` is the unregistered local preimage media type
  `application/vnd.qat.aegis-receipt+json`. Header `3` (content type) is
  deliberately absent, following the RFC 9995 rule that labels 3 and 259 must
  not be confused.
- The **signature slot is the empty byte string**. No test key, private key,
  COSE algorithm header (`1`), key identifier (`4`), X.509 chain, wrapped issuer
  key, or issuer signature is present or implied. No signing package is
  installed or used.
- The **unprotected header** carries an unkeyed SHA-256 commitment to the COSE
  `Sig_structure` bytes (context `"Signature1"`, protected bytes, empty
  external AAD, payload bytes). This is an integrity checksum, **not a
  signature** and **not authenticator or issuer evidence**.
- There is **no transparency service registration, transparency receipt
  (label 394), inclusion/consistency proof, trusted timestamp, external
  anchor, witness, revocation mechanism, or trusted time**. Timestamps from
  the Aegis receipt are not exported.
- Every emitted claim and report carries explicit non-conformance labels:
  `qat.conformance.status = "non_conformant_experimental_unsigned_commitment"`,
  `qat.conformance.official_scitt = false`,
  `qat.conformance.rfc9995 = false`,
  `qat.conformance.official_signed_statement = false`,
  `qat.document.signed = false`, and `qat.document.signature_state =
  "empty_bstr_no_signature"`.
- The verifier in this tool checks deterministic CBOR/profile integrity,
  non-conformance labels, the unkeyed commitment, and **exact agreement with a
  supplied source file** (including re-running the local QAT verifier under
  the requested pins). It does **not** verify an issuer signature because none
  exists. Anyone who edits the claims, payload, or source can also recompute
  the unkeyed commitment; the source comparison and whatever trust you place
  in that source and verifier are the only consistency anchor.
- The issuer label `urn:qat:aegis:unsigned-commitment:v1` in CWT `iss` is a
  profile placeholder, not a real identity and not authenticated.

## Files

- `aegis_to_scitt.py` — deterministic CBOR subset encoder/decoder, artifact
  encoder, verifier and CLI (stdlib only).
- `tests/test_aegis_to_scitt.py` — `unittest` suite using real tracked Aegis
  fixtures and local QAT verifier tests, with synthetic negative/tamper/privacy
  cases.
- `README.md` — this document.

No existing tool, schema, or evidence-covered file is modified by this bridge.
The crosswalk status lives in `docs/SCITT_CROSSWALK.md`.

## Usage

Run from the repository root:

```powershell
# encode a bundle; default runs local `qat aegis verify --json`
python tools/qat-scitt/aegis_to_scitt.py encode `
  examples/aegis-demo/allowed.aegis.json -o allowed.scitt

# verify the artifact against its source (same verifier flags as encode)
python tools/qat-scitt/aegis_to_scitt.py verify allowed.scitt `
  --source examples/aegis-demo/allowed.aegis.json

# both pins -> scoped pinned_local_verifier status
$qatSha = (Get-FileHash target/debug/qat.exe -Algorithm SHA256).Hash.ToLower()
python tools/qat-scitt/aegis_to_scitt.py encode `
  examples/aegis-demo/allowed.aegis.json -o allowed-pinned.scitt `
  --verifier-sha256 $qatSha `
  --public-key cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373
python tools/qat-scitt/aegis_to_scitt.py verify allowed-pinned.scitt `
  --source examples/aegis-demo/allowed.aegis.json `
  --verifier-sha256 $qatSha `
  --public-key cecd31d79ed1f368aee5419f2d1c92aa10703d19e9ad8668f4441f143ccad373

# explicit non-default downgrade: Python preflight only, status not_run
python tools/qat-scitt/aegis_to_scitt.py encode `
  examples/aegis-demo/allowed.aegis.json --no-verify -o allowed-notrun.scitt
python tools/qat-scitt/aegis_to_scitt.py verify allowed-notrun.scitt `
  --source examples/aegis-demo/allowed.aegis.json --no-verify

# bare receipt (top-level schema qat-aegis.receipt/1) -> structural_only
python tools/qat-scitt/aegis_to_scitt.py encode path/to/receipt.json -o receipt.scitt
python tools/qat-scitt/aegis_to_scitt.py verify receipt.scitt `
  --source path/to/receipt.json
```

`encode` writes binary `.scitt` bytes to stdout when `-o/--output` is omitted;
prefer `-o` on Windows. `verify` writes a deterministic JSON report to stdout.
Exit status is `0` only on success; failures print `aegis_to_scitt: error: ...`
to stderr and write no partial artifact/report. Output paths must differ from
the source path; parent directories are created only after encoding succeeds.

Options (shared by `encode` and `verify`):

| Option | Meaning |
|---|---|
| `--qat-bin PATH` | QAT CLI used for full bundle verification. Default: `QAT_BIN`, repo `target/{debug,release}/qat[.exe]`, then `qat` on `PATH`. |
| `--verifier-sha256 HEX` (alias `--qat-sha256`) | Pin the expected 64-hex SHA-256 of the verifier executable. Mismatch refuses before running it. |
| `--public-key HEX` | Pin the expected 64-hex ledger public key passed to `qat aegis verify`. Requires a complete bundle and the external verifier. |
| `--no-verify` | Skip the external QAT verifier; emit `verification.status: "not_run"` after Python structural/derived-hash checks. Cannot combine with either pin. |

Only top-level `qat-aegis.bundle/1` or `qat-aegis.receipt/1` inputs are
accepted; nested wrappers are not searched. A bare receipt cannot be passed to
`--public-key` or `--verifier-sha256` because `qat aegis verify` only verifies
a complete bundle.

## Digest and claim semantics

All values are derived from the parsed input; the converter does not
re-serialize or copy free-text source material.

| Claim (protected CWT Claims map, label 15) | Source / meaning |
|---|---|
| `1` (`iss`) | Fixed placeholder `urn:qat:aegis:unsigned-commitment:v1`; not an authenticated issuer. |
| `2` (`sub`) | `receipt.id` (64-hex Aegis content id). |
| `qat.claims.schema` | Fixed `qat.aegis-scitt-claims/v1`. |
| `qat.profile` | Fixed `qat-scitt-experimental-unsigned-hash-envelope/v1`. |
| `qat.document.kind` | Fixed `unsigned_cose_sign1_shaped_hash_envelope`. |
| `qat.document.signed` | Always `false`. |
| `qat.document.signature_state` | Fixed `empty_bstr_no_signature`. |
| `qat.conformance.status` | Fixed `non_conformant_experimental_unsigned_commitment`. |
| `qat.conformance.official_scitt`, `qat.conformance.rfc9995`, `qat.conformance.official_signed_statement`, `qat.conformance.transparency_registration` | All `false`. |
| `qat.conformance.gaps` | Fixed list: `no_issuer_signature`, `no_cose_algorithm_header`, `no_issuer_key_identifier`, `no_transparency_receipt`, `no_trusted_time`, `unregistered_profile_media_type`. |
| `qat.aegis.input.kind` | `bundle` or `receipt`. |
| `qat.aegis.receipt.schema` | `qat-aegis.receipt/1`. |
| `qat.aegis.receipt.id` | `receipt.id`. |
| `qat.aegis.receipt.digest.alg` | `sha-256`. |
| `qat.aegis.receipt.digest.sha256` | SHA-256 of the canonical receipt preimage (see below); equals the COSE payload bytes. |
| `qat.aegis.receipt.digest.bytes` | Byte length of the canonical receipt preimage. |
| `qat.aegis.input.raw.digest.alg` | `sha-256`. |
| `qat.aegis.input.raw.digest.sha256` | SHA-256 of the exact raw input file bytes. |
| `qat.aegis.input.raw.bytes` | Exact raw input file byte length. |
| `qat.aegis.effect.root.sha256` | `receipt.effect_root` after derived-hash validation. |
| `qat.aegis.policy.digest.sha256` | `receipt.policy_hash` after derived-hash validation. |
| `qat.aegis.policy.verdict` | `receipt.decision.outcome`, validated as a short lowercase token. |
| `qat.aegis.commit.status` | Optional; `receipt.commit.status` when present, validated as a token. |
| `qat.aegis.tree.before.root.sha256`, `qat.aegis.tree.after.root.sha256` | Optional; present only when `before_root` / `after_root` exist in the receipt. |
| `qat.aegis.verification.status` | Scoped local status label (see table below). |
| `qat.aegis.verification.mode` | Matching mode label (see table below). |
| `qat.aegis.verification.scope` | Matching scope label (see table below). |
| `qat.aegis.verification.key_pinned` | Whether `--public-key` was supplied and accepted by QAT. |
| `qat.aegis.verification.verifier_pinned` | Whether `--verifier-sha256` was supplied and matched. |
| `qat.aegis.verification.independent_audit` | Always `false`. |

Canonical receipt preimage:

```text
UTF-8(json.dumps(receipt, sort_keys=True, separators=(",", ":"),
                 ensure_ascii=False, allow_nan=False))
```

This is the same compact sorted-key JSON convention used by the existing QAT
bridges for derived hashes; it is **not** RFC 8785 JCS. The canonical receipt
digest is stable across input formatting, file names, and bundle wrappers;
`qat.aegis.input.raw.digest.sha256` changes when any raw byte, whitespace, or
bundle formatting changes. For a bundle, the canonical preimage covers only
the inner `receipt` object, while the raw digest covers the whole bundle file.
The Aegis `receipt.id` is a separate domain-separated QAT content id and is
not replaced by these SHA-256 values.

### Scoped status labels

| `verification.status` | `mode` | `scope` | When | Pin flags |
|---|---|---|---|---|
| `self_consistent_local_verifier` | `self-consistent` | `local_verifier_report_not_independent_audit` | Bundle passed local `qat aegis verify --json` exact check gate, but not both pins matched. | Reflect actual single/no pins. |
| `pinned_local_verifier` | `pinned` | `local_verifier_report_not_independent_audit` | Bundle passed local verifier; `--verifier-sha256` matched the executable and `--public-key` was accepted (`key_pinned: true`). | Both `true`. Still not an independent audit. |
| `structural_only` | `structural-only` | `python_structural_preflight_only_not_cryptographic_verification` | Bare receipt without `--no-verify`: Python structure/derived-hash checks only. | Both `false`. |
| `not_run` | `not-run` | `python_structural_preflight_only_not_verified` | Explicit `--no-verify` for bundle or bare receipt. | Both `false`. |

No status is a bare `"verified"`. A local QAT pass—even pinned—does not
establish an independent audit, hardware attestation, real-world signer
identity, or issuer authenticity for this unsigned artifact.

## Wire profile

CBOR diagnostic sketch (map keys are deterministically ordered in the actual
bytes; whitespace is illustrative):

```text
18([                                    / CBOR tag 18, COSE_Sign1-shaped /
  <<{                                   / protected header (bstr-encoded map) /
    15: {                               / CWT Claims header /
      1: "urn:qat:aegis:unsigned-commitment:v1",  / placeholder iss /
      2: "<64-hex receipt id>",                    / sub /
      "qat.claims.schema": "qat.aegis-scitt-claims/v1",
      "qat.profile": "qat-scitt-experimental-unsigned-hash-envelope/v1",
      ...all QAT claims and non-conformance labels...
    },
    258: -16,                           / payload-hash-alg = SHA-256 /
    259: "application/vnd.qat.aegis-receipt+json",
    "qat.profile": "qat-scitt-experimental-unsigned-hash-envelope/v1",
    "qat.unsigned": true,
    "qat.conformance.status": "non_conformant_experimental_unsigned_commitment"
  }>>,
  {                                     / unprotected header /
    "qat.unsigned": true,
    "qat.commitment.alg": "sha-256",
    "qat.commitment.sha256": h'<32-byte SHA-256 of Sig_structure>'
  },
  h'<32-byte SHA-256 of canonical receipt JSON>',  / payload digest /
  h''                                   / empty signature, NO signature /
])
```

Algorithm header `1` and content-type header `3` are intentionally absent and
rejected by the profile verifier; labels 258 and 259 are protected. The local
profile media type label `application/vnd.qat.aegis-hash-envelope+cbor` is an
unregistered vendor string used in the verify report and filename convention;
it is not sent in an HTTP request and is not `application/scitt-statement+cose`.

### Deterministic CBOR subset

Implemented directly in Python stdlib:

- definite-length byte/text strings, arrays and maps;
- shortest-form unsigned/negative integer and length arguments;
- map keys limited to integers, byte strings, or text strings, sorted by the
  bytewise lexicographic order of their deterministic encodings (RFC 8949
  section 4.2.1 style), with duplicates rejected;
- UTF-8 text strings only; `false`, `true`, `null`, and tags supported;
- no floats, simple values other than false/true/null, undefined, or
  indefinite-length items;
- strict decoder rejects non-minimal arguments, out-of-order/duplicate map
  keys, invalid UTF-8, trailing bytes, nesting beyond 24 levels, and
  oversize input (`MAX_ARTIFACT_BYTES = 256 KiB`); the artifact parser also
  re-encodes and requires byte-identical output and canonical protected bytes.

Source JSON limits: `MAX_SOURCE_BYTES = 8 MiB`; strict UTF-8 JSON (BOM
accepted), duplicate keys and `NaN`/`Infinity` rejected.

## Verification performed by `verify`

1. Strict deterministic CBOR parse of tag 18, four-element array, protected
   bytes, unprotected map, embedded payload bytes, empty signature bytes, and
   canonical re-encoding.
2. Exact profile header/label sets, non-conformance flags/gaps, CWT `iss`/
   `sub`, claim types and token rules, payload-hash label `258 = -16`,
   preimage label `259`, and status/mode/scope/pin-flag consistency.
3. Recompute SHA-256 over the CBOR-encoded `Sig_structure`
   `["Signature1", protected_bytes, b"", payload_bytes]` and compare with the
   unprotected commitment; require payload bytes equal the claimed receipt
   digest.
4. Re-validate the supplied source (strict JSON, structural checks, receipt
   id/policy hash/effect root/tree roots/ledger anchor; local QAT verifier
   with the same flags unless `--no-verify`) and rebuild expected claims,
   protected bytes, unprotected bytes, payload, and full artifact bytes.
   Report a source-mismatch error naming the differing claim.

The verifier returns a scoped JSON report (`schema:
"qat-scitt-verify-report/1"`, `check_status: "passed"`, `signed: false`,
`issuer_signature_verified: false`,
`signature_check: "not_applicable_empty_signature"`, conformance flags
`false`, `source_match: "passed"`, verification state, artifact digest
identifiers, and check IDs). It never claims a signature was verified.

Negative tests prove that a mutated effect root or receipt digest is rejected
**even after the unkeyed commitment is recomputed** when verified against the
source; a byte change without recomputing the commitment fails the commitment
check. Mutated source receipts/effects and status/mode mismatches also fail.
Because the commitment is unkeyed, this is consistency checking, not
tamper-proof authenticity.

## Privacy and data minimisation

The artifact contains only the allowlisted claims above. It never copies:

- file paths, input filenames, workspace labels, actor names, operation
  program or raw arguments (`argv`), policy contents, effect paths, preview
  fields, confinement notes/backend details, raw stdout/stderr or previews,
  decision reason strings, tree file manifests, ledger proof records/labels,
  authorization tokens, attestation payloads/appraisals, or unknown source
  fields;
- the raw Aegis receipt JSON itself; only its SHA-256 preimage digest and
  allowlisted field claims are present.

Free-text/token positions that are exported (`decision.outcome`,
`commit.status`) must match a short lowercase token pattern and are rejected
otherwise rather than copied. Digests are linkable commitments: the raw input
digest commits bytes that are not otherwise exported, and stable receipt ids
allow correlation. This is data minimisation, not anonymisation.

## Tests

```powershell
python -m unittest discover -s tools\qat-scitt\tests -v
```

Result on the development host: **23 tests, OK** (4.9 s; uses
`target/debug/qat.exe` 3.0.0 when present). Coverage:

- canonical CBOR encoding vectors/map ordering and strict malformed CBOR
  refusals;
- deterministic byte-identical output, formatting-independent canonical
  receipt digest vs raw-input digest, filename independence;
- allowed/blocked bundles, bare receipts with/without roots/commit, all four
  scoped status labels, both-pin requirement, wrong pin/tampered-proof
  refusals, exact verifier check-ID report gate;
- verifier acceptance report labels, mutated effect root and mutated receipt
  digest rejection even with recomputed commitment, stale/unkeyed tamper
  rejection, mutated source rejection, status/mode mismatch rejection;
- malformed/non-conformant artifacts, oversize source/artifact, strict JSON
  failures, derived-hash/ledger-anchor failures, option conflicts, missing
  verifier fail-closed behavior;
- synthetic secret markers in arguments, paths, previews, notes, reasons, and
  policy id never appear in artifact bytes or decoded strings;
- CLI output-file success, stdout behavior, failure without partial output,
  source-overwrite refusal, version, bare-receipt and bundle verification.

Verifier-dependent tests call `skipTest` only when no local QAT binary is
built; on this host all 23 executed without skips.

## Exact gaps and honest limits

- **Unsigned.** No issuer signature exists (`signature` is `h''`), so this is
  not a SCITT Signed Statement and cannot authenticate an issuer.
- **Not RFC 9943 / SCITT conformant.** It borrows the COSE_Sign1 envelope
  shape and CWT Claims location (label 15) but lacks a valid signing
  algorithm/key identifier/issuer key and real issuer attestation; `iss` is a
  placeholder. No Transparency Service, registration policy, VDS, receipt,
  inclusion/consistency proof, or public auditability is implemented.
- **Not RFC 9597 conformant / no registered profile.** Label 15 holds a map
  with QAT text claim labels and placeholder `iss`; no IANA registration or
  CWT profile review exists.
- **Not RFC 9995 conformant.** Header labels `258 = -16` and `259` and the
  pure-digest payload follow the RFC 9995 hash-envelope concept, and label 3
  is absent, but there is no signing algorithm header (`1`), no COSE signature,
  no registered preimage media type, and no `payload_location` (`260`). Normal
  RFC 9995 COSE validation still depends on a valid COSE signature, which is
  absent here.
- **No COSE library interoperability test.** A third-party COSE parser may
  parse the outer structure, but signature/alg validation must fail or reject
  it; this tool only tests its own deterministic subset and profile.
- **Unkeyed commitment is not authenticity.** SHA-256 over the Sig_structure
  detects accidental/changed bytes only when the unprotected commitment is not
  updated. Any party can recompute it; source comparison is what catches a
  forged claim, and source/verifier trust must be established out of band.
- **Local verification scope.** Default bundle verification runs the local QAT
  verifier; without pins it is self-consistent against the embedded ledger
  key, and even dual pins are a local tool pass, not an independent audit.
  Bare receipts and `--no-verify` run only Python structural/derived-hash
  checks (no Sijill signature, tree-diff, policy verdict, effect-node binding,
  or commit-consistency verification).
- **No proof of facts.** Logging or encoding a receipt only binds producer
  statements; it does not prove the underlying effects occurred or the agent's
  behavior was complete. Aegis covers bounded local regular-file content
  effects; recorder/host trust limits from Aegis apply. Re-run the QAT verifier
  and independently inspect effects for stronger assurance.
- **No trusted time, revocation, or external anchor.** Producer timestamps are
  omitted; status/revocation/witness/transparency anchor work is not
  implemented.

## References

- [RFC 9943 — SCITT architecture and Signed Statements](https://www.rfc-editor.org/rfc/rfc9943)
- [RFC 9597 — CWT Claims in COSE Headers](https://www.rfc-editor.org/rfc/rfc9597)
- [RFC 9995 — COSE Hash Envelope](https://www.rfc-editor.org/rfc/rfc9995)
- [RFC 9052 — COSE structures and Sig_structure](https://www.rfc-editor.org/rfc/rfc9052)
- [RFC 8949 — CBOR deterministic encoding](https://www.rfc-editor.org/rfc/rfc8949)
- [SCITT crosswalk status](../../docs/SCITT_CROSSWALK.md)
