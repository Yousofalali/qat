# EAT/CWT Attestation Appraisal (`qat-attest`)

**Status:** research-preview crate and CLI (`qat-attest/2.7.0`). Software-tested only.

`crates/qat-attest` is a pinned-key appraiser for COSE_Sign1 Entity Attestation
Tokens (EAT) carried as CBOR Web Tokens (CWT), plus a deterministic,
self-contained binding exporter (`qat-attestation-binding/1`) for embedding in
a signed QAT/Aegis receipt. It answers one narrow question:

> Does this exact token carry a valid signature under the public key I pinned,
> do its nonce, measurement, subject digest, time claims and debug-status claim
> satisfy my stated policy, and what exactly was appraised?

The exported binding carries the raw token (base64), the expected policy
values, the full `qat-eat-appraisal/1` object, and the pinned public key inside
that appraisal. `qat-attest verify-binding --binding <file>` and the library
API can therefore verify and re-appraise an embedded binding offline, without
the original token file. It does **not** turn a software key into a hardware
root of trust. Read [What this does not prove](#what-this-does-not-prove)
before using the result in a receipt.

## What is in the crate

| Surface | Name |
|---|---|
| Workspace member | `crates/qat-attest` |
| Library | `qat_attest` |
| Binary | `qat-attest` |
| Appraisal JSON schema | `qat-eat-appraisal/1` |
| Binding JSON schema | `qat-attestation-binding/1` |
| Binding verification report schema | `qat-attestation-binding-verification/1` |
| Binding evidence format | `cose-sign1-cwt` |
| Appraiser version string | `qat-attest/2.7.0` (`APPRAISER_VERSION`) |

The crate parses a COSE_Sign1 token from CBOR (bare array, tag 18, tag 61, or
tag 61 wrapping tag 18), verifies the COSE signature under a caller-pinned
key, extracts RFC 8392 CWT and RFC 9711 EAT claims, appraises them against a
caller-supplied policy, and emits the typed appraisal. If and only if the
verdict is `APPRAISED`, it can export a binding whose `appraisal_digest`
commits to the canonical compact appraisal JSON.

Supported signature algorithms:

* `es256`: COSE ES256 (algorithm `-7`), ECDSA over P-256 with SHA-256.
* `eddsa`: COSE EdDSA (algorithm `-8`), Ed25519.

Supported envelopes:

* bare `COSE_Sign1` array;
* COSE tag `18` around the array;
* CWT tag `61` around the array (accepted directly for interoperability);
* CWT tag `61` around COSE tag `18` around the array.

Detached payloads, JSON/JWT EAT encodings, COSE_Sign (multi-signature), MAC,
and encryption are not supported. Unknown CBOR tags, trailing bytes, and
unknown critical headers are rejected.

## What this does not prove

A successful appraisal proves only that the pinned key signed this exact token
and that the signed claims matched the caller's expected values at appraisal
time. It does **not** prove:

* **No hardware attestation is verified.** There is no hardware quote parser
  (TDX/SGX/SEV-SNP/CCA/Nitro/etc.), no endorsement-chain validation, no vendor
  root, no certificate or PKI verification, no TCB/status check, and no check
  that the pinned key is hardware-bound or lives inside a TEE.
* **No measurement was executed.** `measurement` and `subject_digest` are
  signed claims. The appraiser checks equality with the caller's expectations;
  it does not prove that the measured code actually ran.
* **All claims are trusted only as far as the pinned key is trusted.** This
  includes `debug_disabled`, `ueid`, `oemid`, `hwmodel`, `hwversion`, and the
  time claims. A holder of a trusted software key can sign any claim.
* **No key discovery or revocation.** The trust key must be pinned out of band.
  There is deliberately no verify-any mode, no JWKS/key URL/x5chain fallback
  and no revocation check. Offline binding verification reconstructs the
  pinned key from the embedded canonical public key and checks it against the
  embedded fingerprint; trust in that key still comes from the signed receipt
  and the relying party's out-of-band pin.
* **No trusted time.** The CLI uses the local system clock for `verify`/`bind`.
  The library takes `now_unix_secs` from the caller (with optional clock skew).
  Offline `verify-binding` defaults to the embedded evaluation time; use
  `--fresh` or `--at <unix>` to re-appraise at another time. A verifier must
  decide how much it trusts its clock.
* **No replay database.** Freshness comes from an exact `eat_nonce` match,
  required time claims, and the relying party generating a fresh nonce per
  challenge. Expired tokens are rejected, but a token replayed inside its
  validity window is not tracked by this crate.
* **No hardware test fixtures.** All fixtures in `tests/` are **software test
  attesters** that generate test keys inside the test process. They are not
  hardware TEE evidence and carry no hardware-rooted claims.

QAT's broader honesty rules apply: this is a hardened research preview, not an
audit, not production-ready, and not a claim that hardware attestation has
been performed on this host.

### Public-data warning for bindings

`qat-attestation-binding/1` is plain JSON and contains `evidence_base64` (the
entire raw token, including every signed claim) and a full copy of the
appraisal claims. It is not encrypted or redacted. Only embed a token whose
claims are non-secret attestation evidence safe to publish or store in a
receipt. In particular, treat device identifiers such as `ueid` and any
proprietary claims as public if they are placed in a binding.

## Standards basis

* [RFC 9711 — The Entity Attestation Token (EAT)](https://www.rfc-editor.org/rfc/rfc9711.html),
  April 2025: EAT claims, CBOR/CWT claim labels, and the `dbgstat` state
  machine. Relevant sections include §4.1 (`eat_nonce`), §4.2.1 (`ueid`),
  §4.2.3 (`oemid`), §4.2.4 (`hwmodel`), §4.2.5 (`hwversion`), §4.2.9
  (`dbgstat`), §6.4 (constrained-device profile example), and §9 (security
  considerations, including claim trustworthiness and verification keys).
* [RFC 8392 — CBOR Web Token (CWT)](https://www.rfc-editor.org/rfc/rfc8392.html),
  May 2018: claim keys `iss=1`, `sub=2`, `aud=3`, `exp=4`, `nbf=5`, `iat=6`,
  `cti=7`; CWT tag `61`; validation steps in §7.2.
* [RFC 9052 — COSE Structures and Process](https://www.rfc-editor.org/rfc/rfc9052.html):
  `COSE_Sign1` structure and tag `18`, signature algorithms `ES256=-7` and
  `EdDSA=-8`, protected headers, and `Sig_structure` signing input.
* [RFC 9334 — Remote ATtestation procedureS (RATS)](https://www.rfc-editor.org/rfc/rfc9334.html):
  evidence, verifier, appraisal policy, reference values and attestation
  results. `qat-eat-appraisal/1` is this crate's local appraisal result for a
  single pinned-key EAT; it is not a vendor attestation result.
* [RFC 7519 — JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519.html):
  `exp` and `nbf` semantics reused by CWT: the token is valid only before
  `exp` and not before `nbf`.

### `dbgstat` values — RFC correction

Some summaries describe RFC 9711 `dbgstat` as "0 = disabled". That is
incorrect. RFC 9711 §4.2.9 defines:

| `dbgstat` code | RFC 9711 name | Meaning |
|---:|---|---|
| `0` | `enabled` | Debug facilities are enabled — **rejected** |
| `1` | `disabled` | All debug facilities currently disabled — accepted by default; rejected by `--require-secure` |
| `2` | `disabled-since-boot` | All debug facilities disabled since boot — accepted |
| `3` | `disabled-permanently` | Non-manufacturer debug permanently disabled; `oemid` required by RFC — accepted |
| `4` | `disabled-fully-and-permanently` | All debug facilities permanently disabled — accepted |

The implementation follows the RFC:

* default explicit allowlist: `{1, 2, 3, 4}` — debug is currently disabled;
* `--require-secure` tightens it to `{2, 3, 4}` — disabled since boot or
  permanent. (Code `1` then yields `DEBUG_NOT_SECURE` and the appraisal is
  rejected, even though `debug_disabled` is `true`.)
* absent `dbgstat` yields `DEBUG_STATUS_MISSING` and is rejected;
* unknown codes/names are malformed claims and rejected.

The textual RFC names (`enabled`, `disabled`, `disabled-since-boot`,
`disabled-permanently`, `disabled-fully-and-permanently`) are accepted in
CBOR where the numeric code would appear; the appraisal JSON always emits the
numeric RFC code.

## Accepted claim profile

The payload must be an attached byte string containing exactly one CBOR map
(no trailing bytes). Unknown claim labels are ignored as required by RFC 9711
§4. Claim values use the following labels and types:

| Label | Text fallback | Claim | Accepted CBOR value | Required for `APPRAISED` |
|---:|---|---|---|---|
| `1` | `iss` | Issuer | text string | no |
| `2` | `sub` | Subject | text string | no |
| `3` | `aud` | Audience | text string or non-empty array of text strings | no |
| `4` | `exp` | Expiration | integer seconds | **yes** |
| `5` | `nbf` | Not before | integer seconds | **yes** |
| `6` | `iat` | Issued at | integer seconds | **yes** |
| `7` | `cti` | CWT ID | byte string | no |
| `10` | `eat_nonce` / `nonce` | EAT nonce | single non-empty byte string | **yes, exact match** |
| `256` | `ueid` | Universal Entity ID | non-empty byte string | no |
| `258` | `oemid` | Hardware OEM ID | integer PEN, byte string, or text string | no |
| `259` | `hwmodel` | Hardware model | non-empty byte string | no |
| `260` | `hwversion` | Hardware version | text string or array (RFC 9711 version array) | no |
| `263` | `dbgstat` | Debug status | integer `0..=4` or registered text name | **yes, allowlist** |
| `1000` | `measurement` | Measurement | non-empty byte string or hex text | **yes, exact match** |
| `1001` | `subject_digest` | Subject digest | non-empty byte string or hex text | **yes, exact match** |
| `1002` | `report_data` | Alias for subject digest | non-empty byte string or hex text | alias of `subject_digest` |

Details and strictness:

* Duplicate known claim labels (including aliases such as integer `10` and
  text `eat_nonce`) are rejected as malformed claims.
* `eat_nonce` arrays are rejected; this profile is single-nonce.
* `subject_digest` and `report_data` are alternative encodings of the same
  expected value. Either one can satisfy `--expect-subject-digest`. If both
  are present they must be byte-identical; otherwise the claims are malformed.
* `measurement` and subject-digest values may be CBOR byte strings or text
  strings containing hex (optional `0x`). JSON output is always lowercase hex.
* `exp`, `nbf`, and `iat` must be CBOR integers. Floating-point numeric dates
  are rejected. RFC 9711's EAT `iat` is integer seconds; this profile applies
  the same rule to all three time claims.
* RFC 9711 §4.2.9.4 says `oemid` must be present if `dbgstat=3`; this crate
  extracts `oemid` when present but does not make `oemid` a separate
  requirement beyond the `dbgstat` allowlist. A strict profile that needs
  `oemid` must check it in the relying party.
* Byte-string claims serialize as lowercase hex strings in appraisal JSON.
  `hwversion` and `oemid` are preserved in JSON as text/number/array/hex
  according to their CBOR shape.

## Appraisal rules

`appraise(token_bytes, trust_key, policy)` is deterministic for fixed inputs.
The verdict is `APPRAISED` only when all of the following hold and no issue was
recorded:

1. **Token structure**: valid CBOR, single item, accepted tag form, attached
   payload, valid COSE_Sign1 array, non-empty critical-header check passes.
2. **Algorithm pinning**: the *protected* header `alg` is `ES256` when the
   pinned key is `es256`, or `EdDSA` when the pinned key is `eddsa`. A missing
   or mismatched protected `alg`, or an unprotected `alg` that conflicts with
   the protected one, rejects the token.
3. **Signature**: the COSE_Sign1 signature verifies over the exact
   `Sig_structure` (`Signature1`, protected-header bytes, empty external AAD,
   payload) under the pinned key. ES256 uses raw 64-byte `r || s`; EdDSA uses
   Ed25519 strict verification.
4. **Claims parsing**: payload is a valid claims map and known claims pass
   type checks.
5. **Nonce**: `eat_nonce` bytes equal `expected_nonce` byte-for-byte. No
   truncation, prefix, or wildcard matching.
6. **Measurement**: `measurement` bytes equal `expected_measurement`.
7. **Subject digest**: effective `subject_digest` / `report_data` bytes equal
   `expected_subject_digest`.
8. **Time**: all of `exp`, `nbf`, `iat` are present, and with `now` and
   non-negative skew `s`:
   * valid while `exp + s > now` (so `exp == now` is expired);
   * valid when `nbf <= now + s`;
   * valid when `iat <= now + s`.
   CLI skew is `0`; the library exposes `with_clock_skew(seconds)` for callers
   with an explicit clock policy.
9. **Debug disabled**: `dbgstat` is in the default allowlist `{1,2,3,4}`, or
   in `{2,3,4}` when `require_secure` is set.

The appraisal records its decision context so the digest commits to it:
`evaluated_at_unix_secs` (`policy.now_unix_secs`), `clock_skew_secs`
(non-negative effective skew), and `require_secure`. This makes an approved
binding deterministically reproducible and prevents undetected tampering of
the evaluation time or secure-policy flag.

`signature_valid` and the claim-match flags are reported independently for
diagnostics. When the signature is invalid, `claims` may still be filled from
the unverified payload; the verdict remains `REJECTED`. Callers must gate on
`verdict` or `signature_valid && ...`, never on a single match flag.

Issue codes emitted in `issues`:

`MALFORMED_TOKEN`, `DETACHED_PAYLOAD_UNSUPPORTED`, `UNSUPPORTED_CRITICAL_HEADER`,
`ALGORITHM_MISMATCH`, `CONFLICTING_ALGORITHM`, `SIGNATURE_INVALID`,
`MALFORMED_CLAIMS`, `NONCE_MISSING`, `NONCE_MISMATCH`, `MEASUREMENT_MISSING`,
`MEASUREMENT_MISMATCH`, `SUBJECT_DIGEST_MISSING`,
`SUBJECT_DIGEST_MISMATCH`, `TIME_CLAIMS_MISSING`, `TOKEN_EXPIRED`,
`TOKEN_NOT_YET_VALID`, `TOKEN_ISSUED_IN_FUTURE`, `DEBUG_STATUS_MISSING`,
`DEBUG_ENABLED`, `DEBUG_NOT_SECURE`.

## CLI

Build:

```powershell
cargo build -p qat-attest --bin qat-attest
```

### `qat-attest verify`

```text
qat-attest verify --token <file> --trust-key <hex-or-file>
  --algorithm <es256|eddsa>
  --expect-nonce <hex> --expect-measurement <hex> --expect-subject-digest <hex>
  [--require-secure] [--json]
```

Example with placeholder values (replace with real hex):

```powershell
target\debug\qat-attest.exe verify `
  --token .\eat.cbor `
  --trust-key .\attester-p256-pub.hex `
  --algorithm es256 `
  --expect-nonce 1111111111111111111111111111111111111111111111111111111111111111 `
  --expect-measurement 2222222222222222222222222222222222222222222222222222222222222222 `
  --expect-subject-digest 333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333 `
  --require-secure `
  --json
```

* `--trust-key` accepts lowercase/uppercase hex, optional `0x`, or a path to
  a UTF-8 text file containing hex (whitespace/newlines trimmed). Inline hex
  for ES256 is 130 hex characters (65-byte uncompressed SEC1 point); 128 hex
  characters raw `X || Y` and 66 hex characters compressed SEC1 are also
  accepted and canonicalized. EdDSA public keys are 64 hex characters
  (32 bytes). No PEM/DER/x5chain input is supported.
* Canonical public-key bytes used for `trusted_key` and `key_fingerprint`:
  ES256 = 65-byte uncompressed SEC1 (`0x04 || X || Y`); EdDSA = 32-byte
  Ed25519 public key. `key_fingerprint = sha256(canonical_public_key)` in
  lowercase hex.
* With `--json`, stdout is one compact `qat-eat-appraisal/1` JSON line.
  Without `--json`, a human summary is printed.
* Exit codes: `0` = `APPRAISED`; `1` = `REJECTED` (typed appraisal is still
  printed); `2` = CLI usage, file I/O, hex, or trust-key loading error.

### `qat-attest bind`

`bind` takes the same appraisal arguments as `verify` (without `--json`; its
stdout is always JSON):

```powershell
target\debug\qat-attest.exe bind `
  --token .\eat.cbor `
  --trust-key .\attester-p256-pub.hex `
  --algorithm es256 `
  --expect-nonce 1111111111111111111111111111111111111111111111111111111111111111 `
  --expect-measurement 2222222222222222222222222222222222222222222222222222222222222222 `
  --expect-subject-digest 333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333 `
  --require-secure
```

* Exit `0`: stdout is one compact, self-contained `qat-attestation-binding/1`
  JSON line. It embeds the raw token bytes in `evidence_base64`, the expected
  policy values, the full appraisal, and the pinned public key inside
  `appraisal.trusted_key`.
* Exit `1`: no binding is emitted; stdout is empty and stderr carries the
  compact `qat-eat-appraisal/1` `REJECTED` appraisal.
* Exit `2`: input/key error.

The CLI uses the current system clock as `now_unix_secs` with zero skew. That
time is recorded in the binding evidence (`evaluated_at_unix_secs` and the
appraisal object).

### `qat-attest verify-binding`

```text
qat-attest verify-binding --binding <file> [--fresh | --at <unix>]
```

This verifies a `qat-attestation-binding/1` JSON file offline, with no
original token file, trust-key file, or external appraisal file:

```powershell
target\debug\qat-attest.exe verify-binding --binding .\binding.json
```

Steps performed by `verify-binding` (and `verify_binding(&binding)`):

1. Validate schema `qat-attestation-binding/1`, `evidence_format`
   `cose-sign1-cwt`, and `appraiser_version`.
2. Decode `evidence_base64` and check both `binding.evidence_sha256` and
   `binding.appraisal.evidence_sha256` against the decoded raw token bytes.
3. Reconstruct the pinned public key from `binding.appraisal.trusted_key` and
   `binding.alg`, require canonical encoding, and check its SHA-256 against
   `binding.key_fingerprint` and `binding.appraisal.key_fingerprint`.
4. Check `nonce`, `subject_digest`, `measurement`, `expected_nonce`,
   `expected_measurement`, `expected_subject_digest`, `require_secure`,
   `clock_skew_secs`, `evaluated_at_unix_secs`, `appraised.*` flags, and
   `appraisal_digest` against the embedded appraisal and its claims.
5. Re-run `appraise` on the embedded token with the embedded expected values,
   policy flags, and `evaluated_at_unix_secs`; require the verdict to be
   `APPRAISED` and the recomputed appraisal to equal the embedded appraisal
   exactly.

Time modes:

* **Default (no `--fresh`/`--at`)**: deterministic offline re-appraisal at the
  embedded `evaluated_at_unix_secs`. This establishes that the binding and
  embedded appraisal were consistent at appraisal time, and stays
  reproducible for historical receipt verification after token expiry.
* **`--fresh`**: after verifying the embedded binding, re-appraise the
  embedded token at the current system time using the same expected values
  and policy flags; require a current `APPRAISED` verdict.
* **`--at <unix>`**: same as `--fresh`, but at the supplied Unix time. Use
  this to check whether the embedded token is valid at a chosen time.

On success, stdout is one compact JSON verification report:

```json
{
  "schema": "qat-attestation-binding-verification/1",
  "valid": true,
  "time_basis": "embedded",
  "reappraised_at_unix_secs": 1800000000,
  "binding_appraisal_digest": "<binding.appraisal_digest>",
  "reappraisal_digest": "<recomputed appraisal digest>",
  "evidence_sha256": "<sha256 of raw token>",
  "key_fingerprint": "<sha256 of canonical public key>",
  "appraiser_version": "qat-attest/2.7.0",
  "appraisal": { "...": "recomputed qat-eat-appraisal/1" }
}
```

`time_basis` is `embedded`, `fresh`, or `at`. In `embedded` mode
`reappraisal_digest == binding_appraisal_digest`; in `fresh`/`at` mode the
re-appraisal is a new appraisal with a new evaluation time.

Exit codes: `0` = valid and re-appraised; `1` = binding/appraisal/token
rejected (diagnostic on stderr, stdout empty); `2` = file/JSON/clock error.

## JSON outputs

### `qat-eat-appraisal/1`

Illustrative pretty-printed output (the CLI prints compact single-line JSON):

```json
{
  "schema": "qat-eat-appraisal/1",
  "algorithm": "es256",
  "trusted_key": "04...65-byte-sec1-hex...",
  "key_fingerprint": "<sha256 of canonical public key>",
  "signature_valid": true,
  "nonce_matches": true,
  "measurement_matches": true,
  "subject_digest_matches": true,
  "time_valid": true,
  "debug_disabled": true,
  "evaluated_at_unix_secs": 1800000000,
  "clock_skew_secs": 0,
  "require_secure": true,
  "claims": {
    "iss": "https://attester.example/qat",
    "sub": "qat-ati-workload",
    "aud": "qat-receipt",
    "exp": 1800003600,
    "nbf": 1799999940,
    "iat": 1799999940,
    "cti": "c7...16-bytes...",
    "nonce": "11...32-bytes...",
    "ueid": "01...16-bytes...",
    "oemid": 32473,
    "hwmodel": "51542d53572d4d4f44454c",
    "hwversion": ["1.0.0", "semver"],
    "dbgstat": 2,
    "measurement": "22...32-bytes...",
    "subject_digest": "33...48-bytes..."
  },
  "verdict": "APPRAISED",
  "issues": [],
  "evidence_sha256": "<sha256 of raw token bytes>"
}
```

Field notes:

* `evidence_sha256` is SHA-256 of the exact token bytes supplied (including
  any CBOR tag bytes).
* `trusted_key` is the canonical pinned public key hex, not a fingerprint.
  It is public key material, not a secret.
* `claims` contains only parsed known claims; absent optional claims are
  omitted. `dbgstat` is the RFC 9711 numeric code.
* `issues` is an array of `{ "code": "...", "detail": "..." }` objects.
* `verdict` is exactly `APPRAISED` or `REJECTED`.
* `evaluated_at_unix_secs`, `clock_skew_secs`, and `require_secure` record
  the exact evaluation context.
* `appraisal.to_json()` is the compact UTF-8 JSON with this struct field order
  (no whitespace, no trailing newline). `appraisal_digest` is SHA-256 of those
  bytes in lowercase hex. The CLI's `verify --json` output is those bytes plus
  one trailing newline.

### `qat-attestation-binding/1`

```json
{
  "schema": "qat-attestation-binding/1",
  "evidence_sha256": "<sha256 of raw token bytes>",
  "evidence_format": "cose-sign1-cwt",
  "evidence_base64": "<standard padded base64 of exact raw COSE_Sign1 token bytes>",
  "alg": "es256",
  "key_fingerprint": "<sha256 of canonical public key>",
  "nonce": "<lowercase hex from eat_nonce>",
  "subject_digest": "<lowercase hex from subject_digest/report_data>",
  "measurement": "<lowercase hex from measurement>",
  "expected_nonce": "<policy expected nonce, lowercase hex>",
  "expected_measurement": "<policy expected measurement, lowercase hex>",
  "expected_subject_digest": "<policy expected subject digest, lowercase hex>",
  "require_secure": true,
  "clock_skew_secs": 0,
  "evaluated_at_unix_secs": 1800000000,
  "appraisal": { "...": "full qat-eat-appraisal/1 object" },
  "appraisal_digest": "<sha256 of compact qat-eat-appraisal/1 JSON>",
  "appraised": {
    "signature_valid": true,
    "nonce_matches": true,
    "measurement_matches": true,
    "subject_digest_matches": true,
    "time_valid": true,
    "debug_disabled": true
  },
  "appraiser_version": "qat-attest/2.7.0"
}
```

Why these fields:

* `evidence_base64` plus `appraisal.trusted_key` make the binding
  self-contained for offline re-appraisal: public key, raw token, expected
  values, policy flags, evaluation time and the original appraisal are all
  present.
* `expected_nonce`, `expected_measurement`, `expected_subject_digest` are the
  relying party policy reference values. For an approved appraisal they equal
  the corresponding claims in `nonce`, `measurement`, `subject_digest`.
* `key_fingerprint` is SHA-256 of canonical public-key bytes (ES256: 65-byte
  uncompressed SEC1; EdDSA: 32-byte Ed25519). The full public key is
  `appraisal.trusted_key`.
* `appraised` mirrors the six positive flags; all must be true.
* `appraisal_digest` commits to the full embedded appraisal, including its
  evaluation context.

`export_binding(&appraisal, token_bytes, &policy)` refuses anything other than
an `APPRAISED` appraisal with all six flags true, and checks that the supplied
raw token and policy reproduce the supplied appraisal exactly before exporting.

### Offline API

```rust
let binding: qat_attest::AttestationBinding = serde_json::from_slice(&binding_bytes)?;

// Deterministic offline verification + re-appraisal at the embedded time.
let recomputed: qat_attest::Appraisal = qat_attest::verify_binding(&binding)?;
assert_eq!(recomputed, binding.appraisal);

// Optional fresh/later re-appraisal using the embedded token and policy.
let fresh: qat_attest::Appraisal = qat_attest::reappraise_binding(&binding, now_unix_secs)?;
```

`verify_binding(&binding)` returns the deterministically recomputed appraisal
on success. `reappraise_binding(&binding, now_unix_secs)` first verifies the
embedded binding, then re-appraises the embedded token at `now_unix_secs`;
it returns an error if the token is expired `TOKEN_EXPIRED`, not yet valid, or
otherwise rejected. `AttestationBinding::verify()` and
`AttestationBinding::reappraise_at(now_unix_secs)` are method equivalents.

## Rust API

```rust
use qat_attest::{
    appraise, export_binding, verify_binding, AppraisalPolicy, AttestationAlgorithm, TrustKey,
};

fn appraise_and_bind(
    token: &[u8],
    trust_key_spec: &str,
    expected_nonce: &[u8],
    expected_measurement: &[u8],
    expected_subject_digest: &[u8],
    now_unix_secs: i64,
) -> Result<qat_attest::AttestationBinding, Box<dyn std::error::Error>> {
    let key = TrustKey::from_hex_or_file(AttestationAlgorithm::Es256, trust_key_spec)?;
    let policy = AppraisalPolicy::new(
        expected_nonce,
        expected_measurement,
        expected_subject_digest,
        now_unix_secs,
    )
    .with_require_secure(true);
    let appraisal = appraise(token, &key, &policy);
    if !appraisal.is_appraised() {
        return Err(format!("appraisal rejected: {:?}", appraisal.issues).into());
    }
    let binding = export_binding(&appraisal, token, &policy)?;
    let recomputed = verify_binding(&binding)?;
    assert_eq!(recomputed, appraisal);
    Ok(binding)
}
```

Other public items: `TrustKey::from_hex`, `TrustKey::from_bytes`,
`TrustKey::fingerprint`, `parse_cose_sign1`, `parse_claims`, `Claims`,
`DebugStatus`, `Audience`, `HexBytes`, `Appraisal::appraisal_digest`,
`Appraisal::to_json`, `reappraise_binding`, `APPRAISER_VERSION`, `sha256_hex`.

## Mapping to an Aegis effect receipt

The recommended embedding is to put the entire `qat-attestation-binding/1`
object verbatim inside the receipt field designated by the Aegis/ATI schema,
for example the existing attestation slot:

```json
{
  "attestation": {
    "type": "tee",
    "evidence_ref": "eat.cbor",
    "evidence_sha256": "<binding.evidence_sha256>",
    "evidence_format": "cose-sign1-cwt",
    "binding": {
      "schema": "qat-attestation-binding/1",
      "...": "exact export_binding output"
    }
  }
}
```

This document does not change `tools/qat-ati/spec/wire-format-v3.md`; the lead
decides where the binding is embedded and signs it inside the receipt. When
embedded, the receipt signature covers the binding fields. Mapping:

| Binding field | Receipt / policy use |
|---|---|
| `schema`, `appraiser_version` | Select the binding parser and accepted appraiser behavior; reject unknown versions unless explicitly supported. |
| `evidence_sha256`, `evidence_base64` | Commit to and carry the exact EAT bytes, so the receipt can be verified offline without the original token file. |
| `evidence_format` | Must be `cose-sign1-cwt`. |
| `alg`, `key_fingerprint`, `appraisal.trusted_key` | Tie the token to the pinned key/algorithm policy; key fingerprint is SHA-256 of canonical public key bytes; public key enables offline re-appraisal. |
| `nonce`, `expected_nonce` | Match the relying party challenge nonce; must not be chosen by the attester alone. |
| `subject_digest`, `expected_subject_digest` | Bind the appraisal to the receipt's subject/effect/input commitment as defined by the receipt policy. |
| `measurement`, `expected_measurement` | Bind the expected code/model/configuration measurement. |
| `require_secure`, `clock_skew_secs`, `evaluated_at_unix_secs` | Preserve the exact policy context for deterministic re-appraisal. |
| `appraisal`, `appraisal_digest` | Full `qat-eat-appraisal/1` object and SHA-256 of its compact JSON; `appraisal.appraisal_digest()` recomputes it. |
| `appraised.*` | Explicit record of the six positive appraisal flags; all must be true. |

### Offline receipt verification

With the binding embedded, an offline verifier can run:

```powershell
qat-attest verify-binding --binding .\binding.json
```

and receive exit `0`, `valid: true`, the recomputed appraisal, and
`reappraisal_digest == binding_appraisal_digest`. No original token file or
trust-key file is needed. The embedded public key/fingerprint must still be
checked by receipt policy against the out-of-band pinned key, and the binding
must be inside the signed receipt (or otherwise integrity-protected), because
`verify-binding` proves internal consistency and cryptographic validity, not
who chose the key.

Time semantics are explicit:

* Default `verify-binding` re-appraises at the **embedded**
  `evaluated_at_unix_secs`. This stays valid for historical receipt
  verification after token expiry and reproduces the embedded appraisal
  digest.
* `verify-binding --fresh` (or `reappraise_binding(&binding, now)`) checks
  whether the embedded token is valid **now**; it will reject an expired token
  with `TOKEN_EXPIRED`.
* `verify-binding --at <unix>` checks validity at a chosen Unix time.

Do not report a historical default-mode verification as proof that the token
is still fresh; use `--fresh` or `--at` for that claim. Conversely, do not
expect a receipt issued with a short-lived EAT to keep passing `--fresh` after
expiry.

## Tests and fixtures

All test fixtures are **SOFTWARE TEST ATTESTERS — NOT HARDWARE TEE**. They are
built in `crates/qat-attest/tests/common/mod.rs`:

* deterministic software P-256 signing keys produce real COSE_Sign1 ES256
  tokens over real CBOR CWT/EAT claims maps;
* deterministic software Ed25519 signing keys produce real COSE_Sign1 EdDSA
  tokens in all accepted tag forms;
* no network, vendor service, hardware device, or external side effect is
  involved.

Run:

```powershell
cargo test -p qat-attest
```

Coverage (17 appraisal integration tests + 1 CLI integration test exercising
the compiled binary, 362 assertion macro call sites):

* positive ES256 (bare) and EdDSA (bare, tag 18, tag 61, 61(18)) appraisals;
* typed extraction of `iss`, `sub`, `aud` (single and array), `exp`, `nbf`,
  `iat`, `cti`, `eat_nonce`, `ueid`, `oemid`, `hwmodel`, `hwversion`,
  `dbgstat`, `measurement`, `subject_digest` / `report_data`;
* textual custom claim labels, hex-text claim values, textual `dbgstat`,
  `report_data` alias, and exact hex output;
* tampered signature (ES256 and EdDSA), wrong trust key (both algorithms),
  wrong nonce, wrong measurement, wrong subject digest;
* expired token including the `exp == now` boundary, skew boundary, future
  `nbf`, future `iat`, missing time claims;
* `dbgstat` allowlist: codes `1..=4` default, codes `2..=4` with
  `--require-secure`, rejection of code `0` (`enabled`), missing claim, and
  unknown code;
* malformed CBOR, empty input, truncated token, trailing bytes, unsupported
  tag, detached payload, missing/wrong/conflicting algorithm;
* duplicate claims, disagreeing `subject_digest`/`report_data`, missing nonce;
* self-contained binding export, JSON roundtrip, digest stability, offline
  `verify_binding` with no external files, later re-appraisal inside the
  validity window, expiry/before-`nbf` re-appraisal rejection, all-field
  tamper detection (including token, expected values, evaluation context,
  embedded appraisal, flags and digest), rejection of mismatched export
  inputs, EdDSA binding;
* trust-key loading from hex/file, `0x` prefix, raw P-256 `X || Y` vs
  uncompressed SEC1 canonicalization, fingerprint computation, invalid keys;
* real CLI `verify --json`, `bind`, `verify-binding` (default embedded time,
  `--fresh`, `--at` after expiry, tampered binding), trust-key file and
  inline hex, rejected CLI exit code `1`, and no binding output for rejected
  appraisals.

## Follow-ups outside this crate

Hardware-rooted deployment would need separate adapters and policy for vendor
quote verification, endorsement chains, TCB/status freshness, key revocation
and trust-anchor distribution. This crate does not implement those and must
not be described as doing so.
