# qat-approval — experimental approval digest / ticket binding primitive

> ## STATUS: EXPERIMENTAL PROTOTYPE — NOT SHIPPED, NOT THE v3.1 WIRE PROFILE
>
> - **Not shipped / still experimental.** An experimental local `qat approve`
>   CLI wrapper (2026-12-28) exposes request/sign/verify plus narrow
>   `webauthn-verify` and gated `registry-verify` routes, a durable on-disk
>   `FileRegistry`, and local WebAuthn assertion and credential-registry
>   prototypes. This crate is still not wired into the gateway, policy engine,
>   ledger, release receipts, or verifier, and **is not part of v3.0.0**.
>   Package version `0.1.0`, `publish = false`.
> - **Not the v3.1 wire profile.** It is **not** the `qat-exact-call.*` profile
>   drafted in `docs/EXACT_CALL_APPROVAL.md` (no RFC 8785 JCS, no typed
>   recipient/amount/target cross-checks, no browser WebAuthn registration/
>   attestation ceremony or EAT, no approval view, no idempotency keys). Its
>   `qat-approval.*` schemas and binary encoding are its own. No conformance,
>   audit, or production claim is made.
> - **What it does:** verifies **digests and Ed25519 tickets** over envelope
>   values and JSON inputs supplied by the caller. Separate experimental
>   modules verify one pinned-key WebAuthn `webauthn.get` assertion (ES256 or
>   EdDSA) and check a local unsigned credential/role/audience allowlist.
> - **What it does NOT do:** it does **not** observe the target or its live
>   state, does **not** see, canonicalize, or constrain the bytes actually
>   dispatched, and does **not** check that `recipient` / `limits` /
>   `expected_postcondition` agree with `arguments_digest`. `arguments_digest`,
>   `target_state_digest`, and `policy_digest` are **opaque caller-supplied
>   commitments**. A buggy or malicious gate can verify an approved envelope
>   and dispatch different bytes, or sign an envelope whose `recipient` says
>   Alice while `arguments_digest` commits to Mallory; this crate cannot
>   detect either.
> - **For review, treat the passing tests as prototype tests for these narrow
>   building blocks only — not as draft validation or v3.1 evidence.**

## What this primitive covers

An approval that names only a request id or a human-readable summary can be
*signed but wrong*: it can be replayed against changed arguments, a different
target state, a different recipient, a higher limit, after expiry, or a second
time. Given an envelope built by the caller from the exact call, this crate:

1. Hashes an `ActionEnvelope` (14 fields, all bound) with a deterministic,
   domain-separated approval digest.
2. Lets an approver sign an `ApprovalTicket` binding that digest, a
   single-use id, an approval-instance `nonce`, and a ticket expiry (never
   later than the envelope expiry) with Ed25519.
3. Verifies at "dispatch" — `verify_ticket` stateless, `verify_and_consume`
   with a single-use registry claim — and rejects any changed envelope field
   (`DigestMismatch`), changed single-use id (`SingleUseIdMismatch`), wrong
   nonce (`NonceMismatch`), wrong key/signature/domain (`InvalidSignature`),
   wrong schema (`UnsupportedSchema`), expired/not-yet-valid windows
   (`TicketExpired`, `EnvelopeExpired`, ...), replayed ids (`TicketReplayed`),
   malformed/oversized fields, duplicate JSON keys (`DuplicateJsonKey`), and
   non-NFC text (`NonCanonicalUnicode`).

**Everything about the real call is the caller's job.** The gate must normalize
arguments once, compute the digests from exactly the canonical form it will
dispatch, freshly re-observe the target state, cross-check typed fields and
limits against the arguments itself, enforce policy per side-effect class,
and dispatch exactly those canonical bytes. This crate never sees any of that.

## Strict input rules — no silent rewriting

The crate **never normalizes or rewrites text**. Approving a normalized
spelling while a gate dispatches the raw spelling is exactly the ambiguity an
approval binding must not create, so:

| Rule | Raw JSON entry points (`*_json`, `from_json`, `canonical_encode_json`) | `&serde_json::Value` helpers (`canonical_encode`, `digest_arguments`, `digest_target_state`) |
|---|---|---|
| Duplicate object keys at any depth (compared after JSON unescaping) | **Rejected** — `DuplicateJsonKey { field, path, key }` | Cannot be detected: `serde_json::Value` has already collapsed them. Documented limitation; do not feed wire JSON through a `Value` first. |
| Strings / object keys not already Unicode NFC | **Rejected** — `NonCanonicalUnicode { field, path }` | **Rejected** — `NonCanonicalUnicode { field, path }` |
| Top-level text fields (`recipient`, `expected_postcondition`, `target`) not NFC | Rejected — `MalformedField` (or `NonCanonicalUnicode` during the transport scan) | Rejected — `MalformedField` |
| Floats, exponents, `-0` | **Rejected** — `NonIntegerNumber` (serde_json reports `-0` and every non-integer token as `f64`) | Rejected — `NonIntegerNumber` |
| Integers outside `i64` | Rejected — `InvalidValue` | Rejected — `InvalidValue` |
| Nesting deeper than 32 levels | Rejected — `InvalidValue` | Rejected — `InvalidValue` |
| Trailing data / syntax errors / lone surrogates | Rejected — `MalformedJson` | n/a |

Consequences:

* **NFC and NFD spellings never verify interchangeably.** `"José"` (U+00E9) is
  accepted; `"Jose\u{0301}"` (U+0065 U+0301) is rejected with an error telling
  the adapter to normalize at the boundary. Because non-NFC input never
  reaches the encoder, size limits apply to the exact NFC bytes that are bound
  (no pre-NFC/NFC expansion mismatch).
* **Duplicate keys never reach the hasher.** `{"amount":1,"amount":2}`,
  `{"a":1,"\u0061":2}`, nested duplicates, duplicates inside `limits`,
  envelope JSON duplicates, and ticket JSON duplicates are all rejected before
  any value is hashed or any signature is checked.
* **`from_json` is strict by default** for both `ActionEnvelope` and
  `ApprovalTicket` (and `digest_arguments_json` / `digest_target_state_json` /
  `canonical_encode_json` for raw arguments and target state). There is no
  permissive mode.
* **The gate must dispatch the canonical bytes it bound.** Rejecting
  non-canonical input removes silent normalization, but this crate still never
  sees the outbound payload; dispatching different bytes after verification is
  outside its reach.
* Escaped NFC (for example `"Jos\u00e9"` in JSON text) decodes to the same NFC
  string as the literal spelling and is accepted, as RFC 8259 requires.

## Public API

```rust
// Artifacts
pub struct ActionEnvelope { /* 14 fields, all bound into the digest */ }
pub struct ApprovalTicket { /* schema, single_use_id, approval_digest, nonce,
                               issued_at_unix, expires_at_unix, signature */ }
pub struct Digest(String);          // canonical "sha256:" + 64 lowercase hex
pub enum SideEffectClass { ReadOnly, Reversible, Irreversible }   // bound only, not enforced
pub struct VerifiedApproval { single_use_id, approval_digest, nonce,
                              ticket_expires_at_unix, verified_at_unix }

// Digests / canonical encoding (Value inputs: no duplicate-key detection possible)
digest_arguments(&serde_json::Value) -> Result<Digest, ApprovalError>
digest_target_state(target: &str, &serde_json::Value) -> Result<Digest, ApprovalError>
canonical_encode(field, &Value, max_bytes) -> Result<Vec<u8>, ApprovalError>

// Strict raw-JSON entry points (recommended for wire input)
digest_arguments_json(arguments_json: &str) -> Result<Digest, ApprovalError>
digest_target_state_json(target: &str, state_json: &str) -> Result<Digest, ApprovalError>
canonical_encode_json(field, json_text: &str, max_bytes) -> Result<Vec<u8>, ApprovalError>
ActionEnvelope::from_json(&str) -> Result<ActionEnvelope, ApprovalError>   // strict scan + validate
ApprovalTicket::from_json(&str) -> Result<ApprovalTicket, ApprovalError>   // strict scan + validate

// Envelope
ActionEnvelope::validate(&self) -> Result<(), ApprovalError>
ActionEnvelope::approval_digest(&self) -> Result<Digest, ApprovalError>
ActionEnvelope::approval_digest_preimage(&self) -> Result<Vec<u8>, ApprovalError>
ActionEnvelope::canonical_body_bytes(&self) -> Result<Vec<u8>, ApprovalError>

// Tickets and helpers
ApprovalTicket::sign(&SigningKey, &ActionEnvelope, nonce, issued, expires)
    -> Result<ApprovalTicket, ApprovalError>
ApprovalTicket::verify_signature(&self, &VerifyingKey) -> Result<(), ApprovalError>
ApprovalTicket::signing_payload(&self) -> Result<Vec<u8>, ApprovalError>
ApprovalTicket::signing_bytes(&self) -> Result<Vec<u8>, ApprovalError>
ApprovalTicket::validate(&self) -> Result<(), ApprovalError>
generate_single_use_id() -> String          // "ec-" + 32 hex (128 random bits)
generate_nonce() -> String                  // 32 hex (128 random bits)
verifying_key_hex(&VerifyingKey) -> String
parse_verifying_key_hex(&str) -> Result<VerifyingKey, ApprovalError>
domain_message(domain, payload) -> Vec<u8>
domain_digest(domain, payload) -> Digest

// Verification (digest + ticket only; no target/dispatch observation)
verify_ticket(&ActionEnvelope, &ApprovalTicket, &VerifyingKey,
              expected_nonce: &str, now_unix: i64) -> Result<VerifiedApproval, ApprovalError>
verify_and_consume(&ActionEnvelope, &ApprovalTicket, &VerifyingKey,
                   expected_nonce: &str, now_unix: i64,
                   &impl SingleUseRegistry) -> Result<VerifiedApproval, ApprovalError>

// Single-use registry (pluggable; in-memory is process-local only)
pub trait SingleUseRegistry {
    fn claim(&self, single_use_id: &str) -> Result<Claim, RegistryError>;   // Fresh | Replay
    fn is_used(&self, single_use_id: &str) -> Result<bool, RegistryError>;
}
pub struct InMemoryRegistry { /* Mutex<BTreeSet<String>>, lost on restart */ }
FileRegistry::open(dir) -> Result<FileRegistry, RegistryError>
    // durable local markers; rejects symlink/junction/reparse components,
    // canonicalizes and checks directory identity on every operation

// Experimental WebAuthn + local credential registry (separate building blocks)
pub struct WebAuthnAssertion { credential_id_b64url, client_data_json_b64url,
                               authenticator_data_b64url, signature_b64url }
pub struct WebAuthnExpectations<'a> { approval_digest, rp_id, origin,
                                      credential_id, algorithm, public_key,
                                      previous_sign_count, require_user_verification }
verify_webauthn_assertion(&WebAuthnAssertion, &WebAuthnExpectations)
    -> Result<VerifiedWebAuthnAssertion, WebAuthnError>
pub struct CredentialRegistry { schema, credentials: Vec<CredentialEntry> } // unsigned JSON
CredentialRegistry::from_json(&str) -> Result<CredentialRegistry, PolicyError>
CredentialRegistry::authorize(&self, credential_id, &ApprovalContext)
    -> Result<&CredentialEntry, PolicyError>

// Constants
ACTION_ENVELOPE_SCHEMA = "qat-approval.action-envelope/1"
APPROVAL_TICKET_SCHEMA = "qat-approval.ticket/1"
ARGUMENTS_DIGEST_DOMAIN = "qat-approval.arguments/1"
TARGET_STATE_DIGEST_DOMAIN = "qat-approval.target-state/1"
APPROVAL_DIGEST_DOMAIN = "qat-approval.approval-digest/1"
TICKET_SIGNATURE_DOMAIN = "qat-approval.ticket-signature/1"
```

Run the compiled demo:

```sh
cargo run -p qat-approval --example approval_flow
```

## ActionEnvelope

| Field | Type | Constraint |
|---|---|---|
| `schema` | string | exactly `qat-approval.action-envelope/1` |
| `single_use_id` | string | 8..=64 ASCII bytes, starts alphanumeric, then `[A-Za-z0-9._:-]`; caller-chosen, claimed in the registry |
| `server` | string | 1..=128 ASCII bytes from `[A-Za-z0-9._:/-@+]` (tool-server identity) |
| `tool` | string | same alphabet as `server` |
| `operation` | string | same alphabet as `server` (no wildcards) |
| `arguments_digest` | `Digest` | opaque commitment; `digest_arguments_json` (strict) or `digest_arguments` |
| `target_state_digest` | `Digest` | opaque commitment; `digest_target_state_json` (strict) or `digest_target_state` |
| `side_effect_class` | enum | `read_only` \| `reversible` \| `irreversible`; **bound only, not enforced** |
| `recipient` | `Option<String>` | 1..=512 bytes UTF-8, not whitespace-only, already Unicode NFC, no control or bidi controls |
| `limits` | `Option<Value>` | JSON **object**, canonical encoding ≤ 4096 bytes, integer-only numbers, NFC strings/keys |
| `expected_postcondition` | string | 1..=2048 bytes UTF-8, not whitespace-only, already Unicode NFC; `\n` `\r` `\t` allowed, other controls and bidi controls rejected |
| `policy_digest` | `Digest` | opaque commitment to the policy snapshot |
| `issued_at_unix` | `i64` | ≥ 0 |
| `expires_at_unix` | `i64` | `issued_at_unix < expires_at_unix`, lifetime ≤ 86400 s for **every** side-effect class |

`recipient` and `limits` use `null` when absent; `expected_postcondition` is
required. JSON transport uses `deny_unknown_fields`; `from_json` caps input at
16 KiB and runs the strict duplicate-key / NFC scan first.

### Approval digest preimage

```
approval_preimage = ASCII("qat-approval.approval-digest/1") || 0x0A || canonical_encode(envelope_body)
approval_digest   = "sha256:" || lowercase_hex( SHA-256(approval_preimage) )
```

`envelope_body` is an object with exactly these fourteen keys (keys sorted by
the encoder; all text must already be NFC):

`arguments_digest`, `expected_postcondition`, `expires_at_unix`,
`issued_at_unix`, `limits` (canonical object or `null`), `operation`,
`policy_digest`, `recipient` (text or `null`), `schema`, `server`,
`side_effect_class`, `single_use_id`, `target_state_digest`, `tool`.

## Canonical value encoding v1

Exact byte grammar implemented in `src/canonical.rs` and pinned by tests:

```text
value  := null | false | true | int | string | array | object
null   := 0x00
false  := 0x01
true   := 0x02
int    := 0x03 || i64_be                        ; 8 bytes, two's complement, big-endian
string := 0x04 || u64_be(n) || utf8(n bytes)     ; input must already be Unicode NFC
array  := 0x05 || u64_be(count) || value*count   ; order preserved
object := 0x06 || u64_be(count) || entry*count
entry  := u64_be(k) || utf8(k bytes) || value    ; keys must already be NFC, unique, ascending by key bytes
```

* **Strings / keys**: must already be NFC; non-NFC input is rejected, never
  normalized. No case folding, no trimming.
* **Keys**: sorted by bytewise lexicographic order of their UTF-8 bytes;
  duplicate keys rejected (strict parser) and never merged.
* **Numbers**: JSON integers in signed 64-bit range only. Fractions, exponents,
  and `-0` are rejected (`NonIntegerNumber`); integers outside `i64` are
  rejected (`InvalidValue`). Fractions must be represented as scaled integers
  or strings by the adapter.
* **Depth**: at most 32 nested containers (`MAX_JSON_DEPTH`).
* **Size**: `arguments` ≤ 65536 canonical bytes, `target_state` ≤ 65536,
  `limits` ≤ 4096, `target` text ≤ 1024 bytes, raw JSON arguments/target-state
  text ≤ 256 KiB (`MAX_ARGUMENT_JSON_BYTES`, `MAX_TARGET_STATE_JSON_BYTES`).
* **Type tags** keep `true`, `1`, and `"1"` distinct; lengths are u64
  big-endian, so the encoding is unambiguous.

### Domain separation

Every digest preimage is `ASCII(domain) || 0x0A || payload` with fixed labels:

| Constant | Label | Payload |
|---|---|---|
| `ARGUMENTS_DIGEST_DOMAIN` | `qat-approval.arguments/1` | `canonical_encode(arguments)` |
| `TARGET_STATE_DIGEST_DOMAIN` | `qat-approval.target-state/1` | `canonical_encode({"state": state, "target": target})` |
| `APPROVAL_DIGEST_DOMAIN` | `qat-approval.approval-digest/1` | `canonical_encode(envelope_body)` |
| `TICKET_SIGNATURE_DOMAIN` | `qat-approval.ticket-signature/1` | `canonical_encode(ticket_body)` — Ed25519 message, not hashed |

Digests are `"sha256:"` + 64 lowercase hex; uppercase, other algorithms, and
wrong lengths are rejected by `Digest::parse` and by serde.

## ApprovalTicket

```
ticket_body = canonical_encode({
  "schema": "qat-approval.ticket/1",
  "single_use_id": <text>,             // copied from the envelope
  "approval_digest": <"sha256:...">,   // the approved envelope digest
  "nonce": <text>,                     // 16..=128 ASCII from [A-Za-z0-9_-]
  "issued_at_unix": <int>,
  "expires_at_unix": <int>             // must be <= envelope.expires_at_unix
})
signing_bytes = ASCII("qat-approval.ticket-signature/1") || 0x0A || ticket_body
signature     = lowercase_hex( Ed25519(signing_key, signing_bytes) )   // 128 chars
```

Verification uses `ed25519_dalek::VerifyingKey::verify_strict`. The ticket
carries no approver id, role, audience, or public key; the verifier pins one
key out of band. `ApprovalTicket::from_json` caps input at 4 KiB, runs the
strict duplicate-key / NFC scan, and rejects unknown fields.

## Verification algorithm

`verify_ticket` runs these checks in order and returns the first failure:

1. `envelope.validate()` — schema, single-use id, server, tool, operation,
   recipient, limits, postcondition, window/TTL. (Non-NFC text fails here.)
2. `ticket.validate()` — schema, single-use id, nonce, window, signature format.
3. `expected_nonce` format.
4. Ed25519 signature over `ticket.signing_bytes()` with the pinned key.
5. `ticket.single_use_id == envelope.single_use_id` → `SingleUseIdMismatch`.
6. Recomputed `envelope.approval_digest() == ticket.approval_digest` →
   `DigestMismatch`. Every changed envelope field lands here.
7. `ticket.nonce == expected_nonce` → `NonceMismatch`.
8. `ticket.expires_at_unix <= envelope.expires_at_unix` → `TicketOutlivesEnvelope`.
9. Half-open time window `[issued_at_unix, expires_at_unix)`:
   `now >= envelope.issued_at_unix` (`EnvelopeNotYetValid`),
   `now < envelope.expires_at_unix` (`EnvelopeExpired`),
   `now >= ticket.issued_at_unix` (`TicketNotYetValid`),
   `now < ticket.expires_at_unix` (`TicketExpired`).

`verify_ticket` is **stateless** (no replay detection). `verify_and_consume`
calls it and then claims `single_use_id` in the registry:

* `Claim::Fresh` → `Ok(VerifiedApproval)`
* `Claim::Replay` → `TicketReplayed`
* backend error → `Registry` (fail closed: no approval granted)

The registry is consulted only after every stateless check passes, so forged,
expired, or mismatched attempts cannot burn a legitimate approval. A claim
that succeeds and then crashes **does** burn the approval by design.

## Experimental WebAuthn, credential registry and durable local storage

These pieces are local building blocks, not a browser relying-party server or
an authenticated policy system.

* **`webauthn` assertion verifier.** Verifies one pinned-key `webauthn.get`
  assertion (ES256 DER or EdDSA), exact origin, RP ID hash, UP/UV flags, the
  raw-digest challenge, and nonzero counter regression. The challenge is
  `base64url_no_pad(raw32(approval_digest))`; it has no separate audience
  field. `qat approve webauthn-verify` is a **non-gating** assertion check: it
  does not consume a single-use id and takes the previous counter from the
  caller.
* **`credential_registry` is unsigned local policy metadata.** It pins
  credential IDs, approver identities/roles, public keys/algorithms, exact
  audience/RP-ID/origin/operation/side-effect allowlists, validity windows and
  the last accepted counter. Anyone who can write the JSON can change policy.
  It has no registration/attestation, revocation service, quorum, signature or
  transparency log.
* **Gated `qat approve registry-verify` route.**
  * Uses the system clock (`now_unix()`); there is no caller `--now` override.
    It enforces the envelope window via `ActionEnvelope::validate_at(now)`
    before authorization or state changes.
  * **Audience binding:** the CLI requires `--audience` to equal the signed
    `envelope.server` field, and the credential's `allowed_audiences` must
    contain that value. Because `server` is covered by `approval_digest`,
    changing the audience/gate input cannot reuse a signature collected for
    another signed server context. This reuses schema v1's `server` field as
    the audience identifier instead of changing the signed envelope format.
  * After all credential/role/scope/assertion checks pass, it claims the
    envelope's `single_use_id` in `FileRegistry`. `sign_count == 0` is not
    treated as replay protection.
  * **`--registry-digest sha256:...`** optionally pins the SHA-256 of the
    exact registry JSON file bytes. It is checked before parsing,
    authorization, single-use consumption or updates. The digest must come
    from a trusted out-of-band source; the registry itself remains unsigned.
    With `--update-registry`, the post-update file bytes differ from the
    pre-update pin and must be re-pinned after a controlled update.
  * **`--update-registry`** acquires a cooperative `<registry>.lock` file
    with `create_new` before reading the registry, serializes the full
    read-verify-claim-write sequence across cooperating updaters, writes the
    updated registry atomically (unique temp + `sync_all` + rename), and
    removes the lock on success or error. Lock acquisition retries briefly
    (2 s) and fails closed; a stale lock after a crash must be removed
    manually only after confirming no updater is running. Non-cooperating
    writers are not blocked and can still edit the registry.
* **No-follow atomic artifact writes.** `write_pretty` writes JSON to a
  uniquely named `create_new` temp file in the destination directory (Unix
  mode `0600`), flushes and `sync_all`s it, then atomically renames it over
  the destination. It rejects existing destinations that are symlinks/reparse
  points, directories or non-regular files, and on Unix rejects existing
  hardlinks with `nlink > 1`. On Windows, stable `std` (Rust 1.101) does not
  expose `MetadataExt::number_of_links` (it is unstable under
  `windows_by_handle`), so hardlink counts cannot be pre-checked without FFI;
  the atomic rename still replaces the destination directory entry and does
  not open or truncate the existing inode, leaving other hardlinks' bytes
  untouched. Unix also fsyncs the parent directory after rename; Windows has
  no portable std directory-fsync primitive, so directory-entry durability is
  left to the filesystem.
* **Hardened `FileRegistry`.**
  * Rejects `..` components, resolves to an absolute path, walks and creates
    each component safely, and rejects any existing component that is a
    symlink/reparse point (Windows checks `FILE_ATTRIBUTE_REPARSE_POINT` in
    addition to `FileType::is_symlink`). Unix directory components are created
    `0700`; the final directory must not be group/other-writable.
  * Canonicalizes the directory and checks its parent canonical path; records
    directory identity (device/inode on Unix; creation time + file attributes
    on Windows, since volume serial/file index are unstable in stable std) and
    re-validates identity, linked components and canonical paths on every
    `claim`, `is_used` and `claimed_count`. Claims use atomic `create_new`
    markers (`0600` on Unix); write/flush/sync failures are propagated and on
    Unix the directory is fsynced.
  * **Residual limits:** validation and the subsequent open are separate
    syscalls, so a privileged local writer racing between them can still
    attempt a TOCTOU swap (the post-create stability check fails closed if it
    observes the swap but cannot unwrite a marker). A copied, restored or
    snapshot-rolled-back state directory restores prior claims. Ownership/ACL
    checks are limited to Unix mode bits (no stable portable owner/ACL API);
    Windows relies on parent directory ACLs. This is not a distributed or
    cross-host single-use store.

## Error taxonomy (`ApprovalError`)

| Variant | `code()` | Trigger |
|---|---|---|
| `UnsupportedSchema` | `unsupported_schema` | `schema` is not the exact required string |
| `MalformedField` | `malformed_field` | empty/whitespace text, non-NFC top-level text, bad byte, control/bidi char, short id/nonce, bad signature hex |
| `FieldTooLarge` | `field_too_large` | any field, JSON transport, raw JSON input, or canonical payload over its limit |
| `MalformedJson` | `malformed_json` | transport/raw JSON fails to parse, trailing data, lone surrogate, unknown/missing field, bad digest string, wrong type |
| `NonIntegerNumber` | `non_integer_number` | float, exponent, or `-0` inside `arguments`, `limits`, `target_state` (with JSON path) |
| `InvalidValue` | `invalid_value` | integer outside i64, depth > 32, duplicate key in an already-parsed map (with JSON path) |
| `DuplicateJsonKey` | `duplicate_json_key` | raw JSON repeats an object key at any depth; `field` names the input, `path` the object, `key` the repeated key |
| `NonCanonicalUnicode` | `non_canonical_unicode` | raw JSON / `Value` contains a non-NFC string or key; `field` names the input, `path` the location |
| `InvalidEnvelopeWindow` | `invalid_envelope_window` | `expires_at_unix <= issued_at_unix` |
| `EnvelopeTtlTooLong` | `envelope_ttl_too_long` | lifetime > 86400 s |
| `InvalidTicketWindow` | `invalid_ticket_window` | ticket `expires_at_unix <= issued_at_unix` |
| `TicketOutlivesEnvelope` | `ticket_outlives_envelope` | ticket expiry later than envelope expiry |
| `EnvelopeNotYetValid` / `EnvelopeExpired` | `envelope_not_yet_valid` / `envelope_expired` | `now` outside envelope window |
| `TicketNotYetValid` / `TicketExpired` | `ticket_not_yet_valid` / `ticket_expired` | `now` outside ticket window |
| `SingleUseIdMismatch` | `single_use_id_mismatch` | ticket and envelope name different single-use ids |
| `DigestMismatch` | `digest_mismatch` | presented envelope does not hash to the ticket's bound digest |
| `NonceMismatch` | `nonce_mismatch` | ticket nonce ≠ expected nonce |
| `InvalidPublicKey` | `invalid_public_key` | pinned key hex is not a valid Ed25519 point |
| `InvalidSignature` | `invalid_signature` | Ed25519 verification failed (wrong key, altered field, wrong domain) |
| `TicketReplayed` | `ticket_replayed` | single-use id already claimed |
| `Registry` | `registry_error` | registry backend failure (fail closed) |

## Limits (`src/limits.rs`)

| Constant | Value |
|---|---|
| `MAX_IDENTIFIER_BYTES` (`server`, `tool`, `operation`) | 128 |
| `MIN_SINGLE_USE_ID_BYTES` / `MAX_SINGLE_USE_ID_BYTES` | 8 / 64 |
| `MIN_NONCE_BYTES` / `MAX_NONCE_BYTES` | 16 / 128 |
| `MAX_RECIPIENT_BYTES` | 512 |
| `MAX_POSTCONDITION_BYTES` | 2048 |
| `MAX_TARGET_BYTES` | 1024 |
| `MAX_LIMITS_CANONICAL_BYTES` | 4096 |
| `MAX_ARGUMENT_CANONICAL_BYTES` | 65536 |
| `MAX_ARGUMENT_JSON_BYTES` / `MAX_TARGET_STATE_JSON_BYTES` | 262144 / 262144 |
| `MAX_TARGET_STATE_CANONICAL_BYTES` | 65536 |
| `MAX_JSON_DEPTH` | 32 |
| `MAX_ENVELOPE_TTL_SECS` | 86400 |
| `MAX_ENVELOPE_JSON_BYTES` / `MAX_TICKET_JSON_BYTES` | 16384 / 4096 |
| `ED25519_SIGNATURE_HEX_LEN` | 128 |

## Golden vectors

Pinned in `tests/approval.rs` (fixture is ASCII/NFC; unchanged by the strict
mode). Fixture inputs:

* arguments: `{"content":"hello, world","overwrite":true,"path":"/srv/reports/q4.txt","retention_days":30,"tags":["q4","final"]}`
* target: `file:///srv/reports/q4.txt`
* target state: `{"exists":true,"sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","size":12}`
* envelope fields: `schema="qat-approval.action-envelope/1"`,
  `single_use_id="ec-0123456789abcdef0123456789abcdef"`,
  `server="mcp://files.example"`, `tool="write_file"`, `operation="fs.write"`,
  `side_effect_class="reversible"`, `recipient="owner:ops"`,
  `limits={"max_bytes":4096,"max_calls":1}`,
  `expected_postcondition="file:///srv/reports/q4.txt contains `hello, world`"`,
  `policy_digest=sha256:` + 64 × `1`, `issued_at_unix=1800000000`,
  `expires_at_unix=1800000600`.

| Vector | Value |
|---|---|
| `digest_arguments(arguments)` | `sha256:fabf011dce2e6ea185a344a6a51a1f437b06595d3091df72d7091ee980f601e9` |
| `digest_target_state(target, target state)` | `sha256:36d659e653f692fbbacd5f7d39354019519964411f2cf883dddc03d5c1b32d09` |
| `approval_digest()` | `sha256:256e078d334e06273ed2f064fe59490fd88c5281c59ca5c4d23c21ae4f5571bc` |

The same digests were reproduced during development by an independent Python
implementation of the grammar and domain labels. The raw JSON helpers produce
the identical digest for this ASCII/NFC fixture.

## Tests

```sh
cargo test -p qat-approval
```

* `src/*.rs` unit tests — pinned canonical bytes, strict JSON visitor
  (duplicate keys at root/nested/array/escaped, non-NFC rejection, depth,
  floats/`-0`, trailing data), field-length boundaries, non-NFC text fields,
  ticket format, signing/verification, registry.
* `tests/approval.rs` — golden vectors; every-field tamper rejection with
  specific error codes; recomputed-digest "signed-but-wrong" scenarios; expiry
  boundaries (`now == expires_at` rejected); ticket outliving envelope; nonce
  binding/mismatch; wrong key/signature; cross-domain signature and digest
  separation; wrong schema; single-use replay; pluggable registry (recording,
  failing, concurrent 8 threads → one winner); malformed and oversized fields;
  JSON transport limits; **raw JSON duplicate-key rejection at any depth**
  (arguments, nested objects, arrays, escape-spelled duplicates, envelope
  `limits`, ticket JSON); **non-NFC rejection** (raw JSON values/keys, target
  identifiers, target state, envelope `recipient`/`expected_postcondition`,
  `limits` text, transport JSON); **raw number rules** (floats, exponents,
  `-0`, out-of-range integers, trailing data, raw-size limit).
* Doc test in `src/lib.rs` — end-to-end quick-start using the strict raw-JSON
  helpers.

## Limits and non-goals

* **Experimental CLI wrapper only; not v3.1 wire profile.** The local
  `qat approve` command uses this crate for request/sign/verify, required
  raw-payload/target-state digest comparison before consumption in `verify`,
  durable file-backed single-use claims, and separate WebAuthn/
  credential-registry prototype routes. The gateway, ledger, signed release
  receipts and strict verifier do not use it; it is not part of v3.0.0; it
  does not implement `docs/EXACT_CALL_APPROVAL.md` (`qat-exact-call.*`, JCS,
  typed recipient/amount/target, view manifests, browser WebAuthn/EAT
  ceremonies, idempotency).
* **Opaque digests, no live boundary.** Verification sees only the envelope
  and ticket. It never sees raw arguments, the target observation, policy
  state, or the dispatched bytes, and it does not cross-check `recipient`,
  `limits`, or `expected_postcondition` against `arguments_digest`. A gate can
  verify one envelope and dispatch another; that is outside this primitive.
* **No dispatch control.** Strict parsing rejects non-canonical input instead
  of normalizing it, but the gate must still dispatch exactly the canonical
  bytes it hashed. The crate cannot observe what is sent.
* **Local single-use state, not rollback- or cross-host-resistant.**
  `InMemoryRegistry` is process-local and lost on restart. `FileRegistry` is
  durable across restarts on one protected local directory using atomic
  `create_new` markers, symlink/reparse checks, canonical-path/identity
  revalidation and error propagation. It cannot prevent snapshot/copy/restore
  rollback, a local TOCTOU swap by a privileged writer, or cross-host
  concurrent claims; the registry key is the caller-chosen `single_use_id`
  only (not `(single_use_id, approval_digest)`). Keep state storage outside
  an attacker's write/restore control.
* **Ed25519 tickets have no approver context.** Tickets carry no approver id,
  role, audience, or public key; the verifier pins one key. The separate
  experimental `webauthn` + `credential_registry` path adds pinned ES256/EdDSA
  credentials, role and audience/RP-ID/origin/operation/side-effect
  allowlists, validity windows and optional counter persistence, but it is a
  local unsigned policy JSON with no registration/attestation, revocation
  service, audit, quorum, key management or hardware-backed signing.
* **Unsigned registry, cooperative locking only.** `--registry-digest` is an
  optional out-of-band exact-bytes pin, not a registry signature;
  `<registry>.lock` excludes only cooperating updaters and can be left stale
  by a crash; there is no transaction spanning the credential registry file
  and the single-use marker directory (a crash after claim before counter
  write burns the approval by design).
* **No per-class policy.** `side_effect_class` is bound into the digest only;
  `Irreversible` still gets the same 24 h maximum TTL as `ReadOnly`, and
  `expected_postcondition` / `limits` are not evaluated.
* **Number restriction.** Only integer JSON numbers in `i64`; fractions must
  be represented as scaled integers or strings before digesting.
* **Unicode.** NFC is required and non-NFC rejected; mixed-script confusables
  and homoglyphs are not detected or folded.
* **No exactly-once effect guarantee.** A crash after the registry claim burns
  the approval; a lost response after dispatch is ambiguous.
* **Not proof of intent.** A valid signature proves a key holder signed this
  exact digest at this time, not that they understood or were uncoerced.

## Files

```
crates/qat-approval/
  Cargo.toml            # package qat-approval 0.1.0, publish = false
  README.md             # this file
  examples/approval_flow.rs
  src/lib.rs            # crate docs, schema/domain constants, re-exports
  src/canonical.rs      # canonical value encoding v1 + domain helpers (strict NFC)
  src/strict.rs         # strict JSON visitor: duplicate keys, NFC, numbers, depth
  src/digest.rs         # Digest newtype, strict parsing/deserialization
  src/envelope.rs       # ActionEnvelope, SideEffectClass, digest helpers (+ raw JSON)
  src/ticket.rs         # ApprovalTicket sign/verify, nonce/key helpers
  src/registry.rs       # SingleUseRegistry trait, InMemoryRegistry, FileRegistry
  src/credential_registry.rs # unsigned local approver credential/role policy prototype
  src/webauthn.rs       # narrow ES256/EdDSA WebAuthn assertion verifier
  src/verify.rs         # verify_ticket, verify_and_consume, VerifiedApproval
  src/validate.rs       # field validators (identifier/id/nonce/text, NFC)
  src/error.rs          # ApprovalError taxonomy + stable codes
  src/limits.rs         # enforced size/time constants
  tests/approval.rs     # public-API tests + golden vectors + strict-parse tests
```
