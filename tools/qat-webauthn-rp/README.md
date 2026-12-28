# QAT local WebAuthn RP prototype (experimental)

An isolated, localhost relying-party demo for the QAT approval flow. It is
Python-standard-library only, lives entirely under `tools/qat-webauthn-rp/`,
and does not modify any existing crate or tool.

> **Trust boundary — read first.** This is an experimental prototype, **not a
> WebAuthn-certified relying party**. Attestation statement signatures, AAGUID
> policy, and certificate/trust chains are **NOT verified**. Every registration
> result is explicitly recorded with `attestation_verified: false` and
> `attestation_verification: "unsupported"`. The browser registration is
> validated for RP ID hash, UP/UV/AT flags, exact credential ID, and COSE ES256
> key extraction only. Assertion signatures and role/single-use policy are
> verified by the compiled `qat approve registry-verify` CLI, not by Python.

## Files

| File | Purpose |
|---|---|
| `rp_server.py` | Loopback HTTP server, static page serving, challenge store, registry persistence, optional `qat.exe` invocation |
| `webauthn_rp.py` | Registration response validation, `authenticatorData` parsing, COSE key extraction, QAT registry/assertion shaping |
| `cbor_codec.py` | Local minimal CBOR codec adapted from `tools/qat-scitt/aegis_to_scitt.py` (no cross-edit/import) |
| `synthetic_authenticator.py`, `p256_math.py` | Pure-Python synthetic P-256 authenticator for tests and the automated demo |
| `demo_cli.py` | `prepare` for the browser demo; `run` for the full synthetic HTTP → `qat.exe` proof |
| `static/index.html`, `app.js`, `style.css` | Local demo page using `navigator.credentials.create` and `navigator.credentials.get` |
| `tests/test_webauthn_rp.py` | 38 unit, HTTP, and real-`qat.exe` integration tests |
| `work/` | Ignored-by-convention generated demo output (created by commands below) |

## Requirements

- Python 3.10+ (tested on Python 3.12.10); no `cryptography`, `cbor2`, or other
  third-party Python packages.
- Compiled `qat` executable for CLI verification and `demo_cli.py`:
  auto-discovered at `target/debug/qat.exe`, then `target/release/qat.exe`, then
  `qat` on `PATH`, or pass `--qat-exe`.
- A current browser with WebAuthn support for the manual browser flow (open
  the page at `http://localhost:<port>`; `127.0.0.1` is not the same RP ID).

All commands below are written to run from the repository root:

```powershell
cd <local path>
```

## Automated end-to-end proof

```powershell
python tools\qat-webauthn-rp\demo_cli.py run
```

This command:

1. Starts the real loopback HTTP server on an ephemeral port and verifies the
   demo page and browser script are served.
2. Runs a P-256 synthetic authenticator through `POST /api/register/options`
   and `POST /api/register/verify`, checking the options require ES256,
   `userVerification: "required"`, and `residentKey: "preferred"`.
3. Checks the registration evidence marks attestation verification
   unsupported and writes a `qat-approval.credential-registry/1` registry.
4. Creates a real QAT action envelope with the compiled CLI, produces an ES256
   assertion for its approval digest, and submits it to the server.
5. Lets the server invoke the real `qat approve registry-verify` command with
   `--update-registry --json` and checks the accepted
   `qat-approval.registry-verified/1` record.
6. Confirms server-side assertion replay returns HTTP 409, updated-registry
   CLI replay is rejected (signature counter regression), and a pre-counter
   registry-snapshot replay reaches and is rejected by the durable single-use
   marker (`ticket_replayed`).

The last local run produced `QAT WebAuthn RP synthetic end-to-end demo: PASS`
and wrote its full evidence bundle under `tools/qat-webauthn-rp/work/demo/`:

| Artifact | Contents |
|---|---|
| `registry.json` | Exact QAT credential-registry document |
| `registrations/<sha256>.json` | Registration evidence sidecar (including unsupported-attestation flags) |
| `assertion.json` | Latest four-field assertion submitted |
| `verification-record.json` | QAT CLI `registry-verified` receipt record |
| `verification-output.json` | Exact CLI invocation, stdout, stderr, exit code |
| `demo-summary.json` | Boolean checks and replay evidence from the automated run |
| `envelope.json`, `demo-context.json` | Fresh QAT envelope and its approval digest |
| `qat-state/` | QAT durable single-use claim markers |

## Manual browser demo

Prepare a fresh QAT envelope (this resets only the known demo artifacts inside
the chosen work directory) and start the loopback server:

```powershell
python tools\qat-webauthn-rp\demo_cli.py prepare
python tools\qat-webauthn-rp\rp_server.py
```

Open the URL printed by the server as `Open in browser` (normally
**<http://localhost:8788>**). If port 8788 is unavailable and neither `--port`
nor `--origin` was supplied, the server selects the next free port in
8788–8807, updates the prepared `demo-context.json` origin, and prints the
chosen URL. Do not use `127.0.0.1`: the configured RP ID is `localhost`, and
the origin must match `http://localhost:<port>` exactly.

1. Click **Create localhost passkey**. The page fetches
   `/api/register/options` (random 32-byte one-time challenge; ES256 only;
   `userVerification: "required"`; `residentKey: "preferred"`), calls
   `navigator.credentials.create({publicKey})`, then posts the registration
   response to `/api/register/verify`.
2. The server parses `attestationObject` CBOR, validates RP ID hash, UP/UV/AT
   flags, credential ID, and the COSE P-256 public key, then writes
   `registry.json` plus a sidecar evidence file. The page displays the
   mandatory warning that attestation verification is unsupported.
3. The prepared approval digest is loaded automatically, or click **Load
   prepared demo**. Click **Get approval assertion**. The page calls
   `navigator.credentials.get({publicKey})` with the QAT-derived challenge,
   the registered credential in `allowCredentials`, and
   `userVerification: "required"`.
4. **Download assertion.json** saves the exact four-field JSON. **Save + verify
   with qat.exe** posts it to `/api/assertion/finish`; the server saves it and
   invokes `qat approve registry-verify`, displaying the parsed record or
   error.

To repeat an approval, create a fresh envelope and reload the page (restarting
the server also clears its in-memory challenge/intent state):

```powershell
python tools\qat-webauthn-rp\demo_cli.py prepare
```

To force another port, pass a matching port and origin everywhere:

```powershell
python tools\qat-webauthn-rp\demo_cli.py prepare --origin http://localhost:8789
python tools\qat-webauthn-rp\rp_server.py --port 8789 --origin http://localhost:8789
```

Then open `http://localhost:8789`; use that same origin in the manual CLI
command below.

### Manual QAT CLI verification

If the assertion was obtained with **Download assertion.json** (not consumed
by the page's **Save + verify** button), the compiled CLI can verify the saved
files directly:

```powershell
target\debug\qat.exe approve registry-verify `
  --registry tools\qat-webauthn-rp\work\demo\registry.json `
  --state-dir tools\qat-webauthn-rp\work\demo\qat-state `
  --envelope tools\qat-webauthn-rp\work\demo\envelope.json `
  --assertion tools\qat-webauthn-rp\work\demo\assertion.json `
  --audience mcp://payments.example `
  --rp-id localhost `
  --origin http://localhost:8788 `
  --require-role local-approver `
  --update-registry `
  --receipt-out tools\qat-webauthn-rp\work\demo\verification-record.json `
  --json
```

If the page's **Save + verify** button was already used, this command is
expected to reject the assertion as a replay (the single-use marker is already
present). Run `demo_cli.py prepare` and produce a fresh assertion first.

## Protocol details

### Registration options

`POST /api/register/options` returns:

- `challenge`: 32 random bytes, base64url-no-padding, stored in memory for one
  use (300-second TTL by default).
- `pubKeyCredParams`: `[{"type":"public-key","alg":-7}]` only (ES256).
- `authenticatorSelection`: `residentKey: "preferred"`,
  `requireResidentKey: false`, `userVerification: "required"`.
- `attestation: "none"` (the demo does not request an attestation).
- `excludeCredentials`: existing registry credential IDs.

### Registration validation

`POST /api/register/verify` consumes the issued challenge and checks:

- `credential.type == "public-key"`, `id == rawId`, and canonical unpadded
  base64url encoding.
- `clientDataJSON` is strict JSON containing the required `type`, `challenge`,
  `origin`, and `crossOrigin` fields; `type == "webauthn.create"`, challenge matches,
  origin matches exactly, and `crossOrigin` is `false`. Additional fields emitted
  by real WebAuthn clients (for example Chrome's `other_keys_can_be_added_here`)
  are ignored.
- `attestationObject` is a definite-length CBOR map containing exactly `fmt`,
  `attStmt`, and `authData` (no trailing CBOR bytes).
- `authenticatorData[0:32] == SHA-256(rp_id)`.
- Flags: UP (`0x01`) and UV (`0x04`) set; AT (`0x40`) set. If ED (`0x80`) is
  set, one trailing CBOR extension map must parse and consume the remainder;
  extension contents are not trusted.
- Attested credential data has a 1–1023 byte credential ID that equals
  `rawId`, and a COSE key map with `kty=2` (EC2), `alg=-7` (ES256), `crv=1`
  (P-256), 32-byte `x`/`y`, and an on-curve point. Stored
  `public_key_hex` is the 65-byte uncompressed SEC1 point (`04 || x || y`).
- The credential ID was not previously registered.

**Attestation statement verification is unsupported.** `fmt` and `attStmt` are
parsed only as shape/opaque CBOR. No signature, certificate chain, AAGUID
allowlist, root pin, revocation check, or authenticator trust decision is
performed. This is true for `fmt: "none"` and for every other format; the
evidence output always has:

```json
{
  "attestation_verified": false,
  "attestation_verification": "unsupported"
}
```

### Registry shape

`registry.json` contains only the two fields accepted by
`CredentialRegistry::from_json` (`deny_unknown_fields`):

```json
{
  "schema": "qat-approval.credential-registry/1",
  "credentials": [
    {
      "credential_id_b64url": "<unpadded base64url>",
      "approver_id": "local:demo-approver",
      "approver_role": "local-approver",
      "algorithm": "ES256",
      "public_key_hex": "04<64 hex x><64 hex y>",
      "allowed_audiences": ["mcp://payments.example"],
      "allowed_rp_ids": ["localhost"],
      "allowed_origins": ["http://localhost:8788"],
      "allowed_operations": ["*"],
      "allowed_side_effect_classes": ["read_only", "reversible", "irreversible"],
      "not_before_unix": 1799999940,
      "not_after_unix": 1802592000,
      "status": "active",
      "last_sign_count": 0
    }
  ]
}
```

Registration evidence lives in `registrations/<sha256(credential_id)>.json`,
not in the QAT registry entry. The sidecar records verified RP hash, UP/UV,
credential key, flags, AAGUID string, attestation format, an
`attestation_statement_cbor_sha256` fingerprint, and the unsupported
attestation label.

Server flags allow changing defaults:
`--approver-id`, `--approver-role`, `--audience`, repeatable
`--allowed-operation`, `--validity-days`, `--data-dir`, `--origin`, `--rp-id`,
`--qat-exe`, and `--qat-timeout`.

### Assertion shape and challenge

For an approval digest `sha256:<64 hex>`, the WebAuthn challenge is
`base64url_no_padding(raw 32 digest bytes)` — the exact value expected by
`qat-approval`'s `verify_webauthn_assertion` and therefore
`qat approve registry-verify`.

The page downloads and submits exactly the four fields accepted by QAT's
`WebAuthnAssertion` (`deny_unknown_fields`):

```json
{
  "credential_id_b64url": "<unpadded base64url>",
  "client_data_json_b64url": "<unpadded base64url of clientDataJSON bytes>",
  "authenticator_data_b64url": "<unpadded base64url of authenticatorData bytes>",
  "signature_b64url": "<unpadded base64url of ASN.1 DER ES256 signature>"
}
```

`POST /api/assertion/options` accepts `{"approval_digest":"sha256:..."}`, or
uses `demo-context.json` when no digest is supplied. It returns
`challenge`, `rpId`, `allowCredentials` (active registry credentials),
`timeout`, and `userVerification: "required"`. The server records an in-memory
one-time intent for that challenge.

`POST /api/assertion/finish` with
`{"assertion": {...}, "verify_with_qat": true}` validates the exact four-field
shape, consumes the intent, checks `clientDataJSON` type/challenge/origin,
verifies the credential is active in the registry, saves `assertion.json` and a
timestamped copy under `assertions/`, then (when the prepared
`demo-context.json` and `envelope.json` match) runs:

```text
qat approve registry-verify --registry ... --state-dir ... --envelope ...
  --assertion ... --audience ... --rp-id ... --origin ... --require-role ...
  --update-registry --receipt-out ... --json
```

The JSON response reports `qat.attempted`, `qat.ok`, `qat.exit_code`, the
parsed `qat.record`, and raw stdout/stderr. If the CLI is missing, the
assertion is still saved (save-only mode). If `verify_with_qat` is `false`,
the server saves the assertion without invoking QAT.

### HTTP endpoints

| Method and path | Behavior |
|---|---|
| `GET /` | Demo page |
| `GET /app.js`, `GET /style.css` | Local static assets (strict CSP, no CDN) |
| `GET /api/health` | Config summary and `qat_available` flag |
| `GET /api/registry` | Current registry entries and count |
| `GET /api/demo-context` | Prepared approval digest metadata, or 404 |
| `POST /api/register/options` | Issue one-time random registration challenge and options |
| `POST /api/register/verify` | Validate registration and persist registry entry + sidecar |
| `POST /api/assertion/options` | Issue assertion options for `approval_digest` |
| `POST /api/assertion/finish` | Save assertion and optionally invoke `qat.exe` |

The server binds only `127.0.0.1`, accepts only localhost Host headers, checks
the `Origin` header on POST when present, and sends `Cache-Control: no-store`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and a restrictive
Content-Security-Policy for the page.

## Limitations and non-claims

- **No WebAuthn conformance claim, certification, audit, or production
  readiness.** Registration checks are a focused subset written for this demo.
- **No authenticator attestation trust.** Attestation statements (`fmt`,
  `attStmt`, `x5c`, signatures, AAGUID meaning, trust chains, revocation) are
  never verified. `attestation_verified` is always `false`.
- **No assertion signature verification in Python.** The Python server checks
  assertion shape, pending intent, clientData basics, and credential registry
  membership. Only `qat approve registry-verify` verifies the ES256 assertion
  signature, counter, role/audience/origin/RP policy, and single-use claim.
- **ES256 only.** COSE EdDSA/other algorithms, non-P-256 curves, packed/TPM/
  Apple/Android attestation semantics, and U2F are unsupported.
- **CBOR subset.** Definite-length items only; no indefinite strings/maps/
  arrays, floats, or simple values other than `false`/`true`/`null`; maximum
  nesting depth 24; 512 KiB decoded `attestationObject` limit. Duplicate map
  keys and trailing bytes are rejected. Map key order is accepted regardless
  of canonical ordering.
- **`clientDataJSON` requires the four core fields, not an exact key set.** It
  must contain `type`, `challenge`, `origin`, and `crossOrigin: false`; extra
  fields emitted by standards-compliant browsers are tolerated (QAT's Rust
  parser likewise ignores them). Cross-origin frames (`crossOrigin: true`) and
  missing fields are rejected.
- **Challenge state is in-memory.** A server restart invalidates pending
  registration challenges and assertion intents. The registry and QAT claim
  markers persist. Registration challenges are random and single-use.
  Assertion challenges are deterministically derived from the approval digest;
  freshness/replay protection for approvals comes from the QAT envelope
  `single_use_id` and signature counter, not from a second random RP challenge.
- **Local single-approver demo policy, not an IdP.** All registered credentials
  get the same configured approver id/role, `allowed_operations` defaults to
  `*`, and endpoints are unauthenticated on loopback. There is no user/role
  management, revocation UI, credential discovery, rate limiting, TLS, or
  multi-tenant isolation. Do not expose the server publicly.
- **Exact browser origin matters.** `rp_id` must equal the origin hostname; use
  `http://localhost:<port>` and keep `--port`, `--origin`, and the browser URL
  aligned. Changing the port requires a new `demo_cli.py prepare --origin ...`
  and server `--origin ...`.
- **No real-browser automation in the test suite.** Tests exercise the HTTP
  endpoints and static page with a synthetic authenticator; the manual page
  uses the browser's real `navigator.credentials.create/get`. The synthetic
  authenticator's private key is generated in memory and never written to
  disk.
- **QAT CLI auto-invocation needs the prepared demo context.** Without
  `demo-context.json` + matching `envelope.json`, the page saves the assertion
  only; use the manual CLI command above for other envelopes.
- `demo_cli.py` removes only its known generated artifacts inside the selected
  work directory and refuses to use the repository root or tool root as the
  work directory.

## Tests

Run from the repository root:

```powershell
python -m unittest discover -s tools\qat-webauthn-rp\tests -t tools\qat-webauthn-rp -v
```

Latest local result: **38 tests ran, 38 passed, 0 failed, 0 skipped**
(`OK`; about 1–2 seconds on Windows). Coverage includes:

- 8 CBOR codec tests (round-trip, non-canonical map order acceptance, trailing
  bytes, duplicate keys, indefinite lengths, depth, oversize, offset decoding).
- 3 pure-Python P-256 / synthetic-authenticator tests.
- 17 COSE/registration tests: valid extraction, wrong algorithm/key type/curve,
  short/off-curve keys, RP hash, UP/UV/AT flags, challenge, origin, type,
  crossOrigin, extra clientData fields, credential ID equality, attestation
  marked unsupported, extension parsing, trailing/truncated authData, bad CBOR,
  non-canonical base64url.
- 4 registry-entry / assertion-shape / digest-to-challenge tests.
- 5 live HTTP server tests (page/CSP/health, registration + one-time challenge,
  duplicate credential, save-only assertion + replay rejection, invalid
  digest/headers).
- 1 integration test that runs the full synthetic flow through the real
  compiled `qat.exe` and verifies both replay rejection paths.

Optional JavaScript syntax check:

```powershell
node --check tools\qat-webauthn-rp\static\app.js
```

## CBOR provenance

`cbor_codec.py` is a local adaptation of the minimal pure-Python encoder/
decoder in `tools/qat-scitt/aegis_to_scitt.py` (classes/functions for
`CBORTag`, head encoding, deterministic encoding, and decoding). The local copy
adds offset-returning decoding for COSE keys inside `authenticatorData`, relaxes
map key-order enforcement for WebAuthn CBOR, and keeps duplicate-key, depth,
size, definite-length, and trailing-byte rejection. No file outside
`tools/qat-webauthn-rp/` is imported or modified.
