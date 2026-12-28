# qat-approval — exact-call approval binding (experimental prototype)

> **STATUS: EXPERIMENTAL PROTOTYPE — NOT SHIPPED.**
> This crate is **not** wired into the QAT CLI, gateway, policy engine, ledger,
> or release receipts, and it is **not** part of the v3.0.0 release. It is a
> standalone, compile-tested library prototype on the v3.1 development line.
> Its `qat-approval.*` schema labels are its own: they are **not**
> wire-compatible with the `qat-exact-call.*` design draft in
> `docs/EXACT_CALL_APPROVAL.md`, and it does not implement that profile. No
> conformance, audit, or production claim is made.

## What this is

The answer to the *signed-but-wrong* gap: an approval that is signed but not
bound to the exact call can be replayed against changed arguments, a different
target state, a larger limit, a later time, or a second execution. This crate
binds an approval to **one exact call**:

1. Build an `ActionEnvelope` from the fully normalized call. Raw arguments are
   represented by `arguments_digest` (`digest_arguments`), the target and its
   observed state by `target_state_digest` (`digest_target_state`).
2. Compute the deterministic, domain-separated `approval_digest()` of the
   envelope.
3. The approver signs an `ApprovalTicket` binding that digest, an
   approval-instance `nonce`, and a ticket expiry (never later than the
   envelope expiry) with Ed25519.
4. At dispatch, `verify_and_consume` re-validates both artifacts, recomputes
   the digest, checks signature, binding, nonce, expiry, and atomically claims
   the single-use id in a `SingleUseRegistry` (`InMemoryRegistry` is the
   prototype backend).

Any change to any envelope field yields a different digest, so the old ticket
fails with `DigestMismatch`. Expired tickets fail with `TicketExpired` or
`EnvelopeExpired`. Reused tickets fail with `TicketReplayed`. Wrong keys,
domains, schemas, malformed fields, and oversized fields have their own
explicit errors.

What it is **not**: it does not prove the approver understood the call, was
uncompromised, or that the gate displayed the truth; it does not evaluate
`expected_postcondition`, re-read the target, enforce policy per side-effect
class, manage keys/revocation, or provide idempotent dispatch. See
[Limits and non-goals](#limits-and-non-goals).

## Public API

```rust
// Artifacts
pub struct ActionEnvelope { /* 14 fields, all bound into the digest */ }
pub struct ApprovalTicket { /* schema, single_use_id, approval_digest, nonce,
                               issued_at_unix, expires_at_unix, signature */ }
pub struct Digest(String);          // canonical "sha256:" + 64 lowercase hex
pub enum SideEffectClass { ReadOnly, Reversible, Irreversible }
pub struct VerifiedApproval { single_use_id, approval_digest, nonce,
                              ticket_expires_at_unix, verified_at_unix }

// Construction / digests
ActionEnvelope::validate(&self) -> Result<(), ApprovalError>
ActionEnvelope::approval_digest(&self) -> Result<Digest, ApprovalError>
ActionEnvelope::approval_digest_preimage(&self) -> Result<Vec<u8>, ApprovalError>
ActionEnvelope::canonical_body_bytes(&self) -> Result<Vec<u8>, ApprovalError>
ActionEnvelope::from_json(&str) -> Result<ActionEnvelope, ApprovalError>
digest_arguments(&serde_json::Value) -> Result<Digest, ApprovalError>
digest_target_state(target: &str, &serde_json::Value) -> Result<Digest, ApprovalError>
generate_single_use_id() -> String          // "ec-" + 32 hex (128 random bits)
generate_nonce() -> String                  // 32 hex (128 random bits)
canonical_encode(field, &Value, max_bytes) -> Result<Vec<u8>, ApprovalError>
domain_message(domain, payload) -> Vec<u8>
domain_digest(domain, payload) -> Digest

// Tickets
ApprovalTicket::sign(&SigningKey, &ActionEnvelope, nonce, issued, expires)
    -> Result<ApprovalTicket, ApprovalError>
ApprovalTicket::verify_signature(&self, &VerifyingKey) -> Result<(), ApprovalError>
ApprovalTicket::signing_payload(&self) -> Result<Vec<u8>, ApprovalError>
ApprovalTicket::signing_bytes(&self) -> Result<Vec<u8>, ApprovalError>
ApprovalTicket::validate(&self) -> Result<(), ApprovalError>
ApprovalTicket::from_json(&str) -> Result<ApprovalTicket, ApprovalError>
verifying_key_hex(&VerifyingKey) -> String
parse_verifying_key_hex(&str) -> Result<VerifyingKey, ApprovalError>

// Verification
verify_ticket(&ActionEnvelope, &ApprovalTicket, &VerifyingKey,
              expected_nonce: &str, now_unix: i64) -> Result<VerifiedApproval, ApprovalError>
verify_and_consume(&ActionEnvelope, &ApprovalTicket, &VerifyingKey,
                   expected_nonce: &str, now_unix: i64,
                   &impl SingleUseRegistry) -> Result<VerifiedApproval, ApprovalError>

// Single-use registry (pluggable)
pub trait SingleUseRegistry {
    fn claim(&self, single_use_id: &str) -> Result<Claim, RegistryError>;   // Fresh | Replay
    fn is_used(&self, single_use_id: &str) -> Result<bool, RegistryError>;
}
pub struct InMemoryRegistry { /* Mutex<BTreeSet<String>>, process-local only */ }

// Constants
ACTION_ENVELOPE_SCHEMA = "qat-approval.action-envelope/1"
APPROVAL_TICKET_SCHEMA = "qat-approval.ticket/1"
ARGUMENTS_DIGEST_DOMAIN = "qat-approval.arguments/1"
TARGET_STATE_DIGEST_DOMAIN = "qat-approval.target-state/1"
APPROVAL_DIGEST_DOMAIN = "qat-approval.approval-digest/1"
TICKET_SIGNATURE_DOMAIN = "qat-approval.ticket-signature/1"
```

Run the compiled demo (it prints each acceptance and rejection):

```sh
cargo run -p qat-approval --example approval_flow
```

## ActionEnvelope

| Field | Type | Constraint |
|---|---|---|
| `schema` | string | exactly `qat-approval.action-envelope/1` |
| `single_use_id` | string | 8..=64 ASCII bytes, starts alphanumeric, then `[A-Za-z0-9._:-]`; claimed in the registry |
| `server` | string | 1..=128 ASCII bytes from `[A-Za-z0-9._:/-@+]` (tool-server identity) |
| `tool` | string | same alphabet as `server` |
| `operation` | string | same alphabet as `server` (no wildcards) |
| `arguments_digest` | `Digest` | `digest_arguments(&Value)` |
| `target_state_digest` | `Digest` | `digest_target_state(target, &state)` |
| `side_effect_class` | enum | `read_only` \| `reversible` \| `irreversible` |
| `recipient` | `Option<String>` | 1..=512 bytes UTF-8, not whitespace-only, no control or bidi controls |
| `limits` | `Option<Value>` | JSON **object**, canonical encoding ≤ 4096 bytes, integer-only numbers |
| `expected_postcondition` | string | 1..=2048 bytes UTF-8, not whitespace-only; `\n` `\r` `\t` allowed, other controls and bidi controls rejected |
| `policy_digest` | `Digest` | digest of the policy snapshot the approval was evaluated under |
| `issued_at_unix` | `i64` | ≥ 0 |
| `expires_at_unix` | `i64` | `issued_at_unix < expires_at_unix`, lifetime ≤ 86400 s (`MAX_ENVELOPE_TTL_SECS`) |

`recipient`, `limits`, and `expected_postcondition` are optional/required per
the struct; `recipient` and `limits` use `null` when absent. `expected_postcondition`
is required and must be non-empty. JSON transport form uses `deny_unknown_fields`;
`ActionEnvelope::from_json` caps input at 16 KiB.

### Approval digest preimage

The digest is computed over a **canonical binary encoding**, never over JSON
text:

```
approval_preimage = ASCII("qat-approval.approval-digest/1") || 0x0A || canonical_encode(envelope_body)
approval_digest   = "sha256:" || lowercase_hex( SHA-256(approval_preimage) )
```

`envelope_body` is an object with exactly these fourteen keys (keys sorted by
the encoder; strings NFC-normalized):

| Key | Encoded value |
|---|---|
| `arguments_digest` | `sha256:...` text |
| `expected_postcondition` | text (NFC) |
| `expires_at_unix` | integer |
| `issued_at_unix` | integer |
| `limits` | canonical object, or `null` |
| `operation` | text |
| `policy_digest` | `sha256:...` text |
| `recipient` | text (NFC), or `null` |
| `schema` | `qat-approval.action-envelope/1` |
| `server` | text |
| `side_effect_class` | `read_only` \| `reversible` \| `irreversible` |
| `single_use_id` | text |
| `target_state_digest` | `sha256:...` text |
| `tool` | text |

## Canonical value encoding v1

This is the exact byte grammar implemented in `src/canonical.rs` and pinned by
unit tests and golden vectors. It exists so the digest preimage has one and
only one byte string per value:

```text
value  := null | false | true | int | string | array | object
null   := 0x00
false  := 0x01
true   := 0x02
int    := 0x03 || i64_be                        ; 8 bytes, two's complement, big-endian
string := 0x04 || u64_be(n) || utf8(n bytes)     ; NFC-normalized UTF-8
array  := 0x05 || u64_be(count) || value*count   ; order preserved
object := 0x06 || u64_be(count) || entry*count
entry  := u64_be(k) || utf8(k bytes) || value    ; keys NFC, unique, ascending by key bytes
```

Rules for converting a `serde_json::Value`:

* **Strings / keys**: normalized to Unicode NFC (`"é"` U+00E9 == `"e\u{0301}"`);
  no case folding, no trimming.
* **Keys**: sorted by the bytewise lexicographic order of the NFC key's UTF-8
  encoding; two keys that become equal after NFC are rejected
  (`InvalidValue`), never merged.
* **Numbers**: must be JSON integers in signed 64-bit range. Any number with a
  fraction or exponent (`1.0`, `1e2`, `0.5`) is rejected with
  `NonIntegerNumber` (never rounded or reformatted); integers outside `i64`
  are rejected (`InvalidValue`). Represent fractional quantities as integer
  minor units or strings.
* **Depth**: at most 32 nested containers (`MAX_JSON_DEPTH`); deeper input is
  rejected.
* **Size**: `arguments` ≤ 65536 canonical bytes, `target_state` ≤ 65536,
  `limits` ≤ 4096, `target` text ≤ 1024 bytes.
* **Type tags** keep `true`, `1`, and `"1"` distinct; lengths are u64
  big-endian so the encoding is unambiguous.

### Domain separation

Every digest preimage is `ASCII(domain) || 0x0A || payload`, where `domain` is
one of these fixed constants:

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

Verification uses `ed25519_dalek::VerifyingKey::verify_strict`; non-canonical
or malleable signatures are rejected. The ticket does not carry the approver's
public key: the verifier pins it out of band. `ApprovalTicket::from_json` caps
input at 4 KiB and rejects unknown fields. Tickets are Ed25519-only; there is
no algorithm field to downgrade.

## Verification algorithm

`verify_ticket` runs these checks in this exact order and returns the first
failure:

1. `envelope.validate()` — schema, single-use id, server, tool, operation,
   recipient, limits, postcondition, window/TTL.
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

`verify_ticket` is **stateless**: it cannot detect replay. `verify_and_consume`
calls it and then claims `single_use_id` in the registry:

* `Claim::Fresh` → `Ok(VerifiedApproval)`
* `Claim::Replay` → `TicketReplayed`
* backend error → `Registry` (fail closed: no approval granted)

The registry is consulted only after every stateless check passes, so forged,
expired, or mismatched attempts cannot burn a legitimate approval. A claim
that succeeds and then crashes **does** burn the approval by design; issue a
new approval instead of retrying with the old one.

## Error taxonomy (`ApprovalError`)

| Variant | `code()` | Trigger |
|---|---|---|
| `UnsupportedSchema` | `unsupported_schema` | `schema` is not the exact required string |
| `MalformedField` | `malformed_field` | empty/whitespace text, bad byte, control/bidi char, short id/nonce, bad signature hex |
| `FieldTooLarge` | `field_too_large` | any field, JSON transport, or canonical payload over its limit |
| `MalformedJson` | `malformed_json` | transport JSON fails to parse, unknown/missing field, bad digest string, wrong type |
| `NonIntegerNumber` | `non_integer_number` | float/exponent number inside `arguments`, `limits`, `target_state` (with JSON path) |
| `InvalidValue` | `invalid_value` | integer outside i64, depth > 32, duplicate keys after NFC (with JSON path) |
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

## Limits (all enforced constants in `src/limits.rs`)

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
| `MAX_TARGET_STATE_CANONICAL_BYTES` | 65536 |
| `MAX_JSON_DEPTH` | 32 |
| `MAX_ENVELOPE_TTL_SECS` | 86400 |
| `MAX_ENVELOPE_JSON_BYTES` / `MAX_TICKET_JSON_BYTES` | 16384 / 4096 |
| `ED25519_SIGNATURE_HEX_LEN` | 128 |

## Golden vectors

Pinned in `tests/approval.rs`. Fixture inputs:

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

These three values were also reproduced by an independent Python
implementation of the grammar and domain labels above (Python's
`unicodedata.normalize("NFC", ...)`, `struct.pack(">Q"/">q", ...)`, and
`hashlib.sha256`), so the documented wire format is sufficient to recompute
them without this crate.

## Tests

```sh
cargo test -p qat-approval
```

* `src/*.rs` unit tests — canonical encoding pinned bytes, NFC keys/values,
  duplicate-key rejection, depth and number rules, golden domain message,
  field-length boundaries, ticket format, signing/verification, registry.
* `tests/approval.rs` — golden vectors, every-field tamper rejection with
  specific error codes, recomputed-digest "signed-but-wrong" scenarios, expiry
  boundary (`now == expires_at` rejected), ticket outliving envelope, nonce
  binding/mismatch, wrong key/signature, cross-domain signature and digest
  separation, wrong schema, single-use replay, pluggable registry (recording
  and failing backends), concurrent redemption (exactly one winner), malformed
  and oversized fields, JSON transport round trips and limits.
* Doc test in `src/lib.rs` — the end-to-end quick-start flow.

## Limits and non-goals

* **Not integrated.** No CLI command, gateway hook, receipt field, ledger
  entry, or verifier flag uses this crate; nothing here ships in v3.0.0.
* **Not the design-draft profile.** `docs/EXACT_CALL_APPROVAL.md` proposes a
  different, larger profile (`qat-exact-call.*`, RFC 8785 JCS, WebAuthn/EAT
  ceremonies, typed recipient/amount, idempotency keys, approval views). This
  crate shares the goal but not the schemas, encoding, or feature set.
* **In-memory single-use state only (prototype).** `InMemoryRegistry` is
  process-local and lost on restart. Durable single-use enforcement needs a
  `SingleUseRegistry` backend with atomic compare-and-set in durable storage;
  until then, replay across restarts or hosts is not prevented.
* **No target re-observation.** The caller must compute `arguments_digest`
  and `target_state_digest` from the actual outbound payload and freshly read
  target state immediately before `verify_and_consume`; this crate compares
  bytes and digests, it does not observe the world.
* **No policy evaluation.** `side_effect_class`, `policy_digest`, `limits`,
  and `expected_postcondition` are bound into the digest but not interpreted
  here; there is no per-class TTL or ceremony enforcement.
* **No key management or approver authorization.** Keys are caller-supplied
  Ed25519 keys; there is no revocation, rotation, quorum, WebAuthn, or
  hardware-rooted signing. "Pinned key signed this ticket" is the only
  authenticity statement.
* **Number restriction.** Only integer JSON numbers in `i64` are supported;
  fractional or very large numbers must be represented by the adapter as
  scaled integers or strings before digesting.
* **Unicode.** NFC normalization and control/bidi rejection are applied;
  mixed-script confusables and homoglyphs are not detected or folded.
* **No exactly-once effect guarantee.** Approvals are single-use, but a crash
  after the registry claim burns the approval, and a lost response after
  dispatch is ambiguous; reconciliation/idempotency are out of scope.
* **Not proof of intent.** A valid signature proves a key holder signed this
  exact digest at this time, not that they understood or were uncoerced.

## Files

```
crates/qat-approval/
  Cargo.toml            # package qat-approval 0.1.0, publish = false
  README.md             # this file (encoding spec + golden vectors)
  examples/approval_flow.rs
  src/lib.rs            # crate docs, schema/domain constants, re-exports
  src/canonical.rs      # canonical value encoding v1 + domain helpers
  src/digest.rs         # Digest newtype, strict parsing/deserialization
  src/envelope.rs       # ActionEnvelope, SideEffectClass, digest helpers
  src/ticket.rs         # ApprovalTicket sign/verify, nonce/key helpers
  src/registry.rs       # SingleUseRegistry trait, InMemoryRegistry
  src/verify.rs         # verify_ticket, verify_and_consume, VerifiedApproval
  src/validate.rs       # field validators (identifier/id/nonce/text)
  src/error.rs          # ApprovalError taxonomy + stable codes
  src/limits.rs         # enforced size/time constants
  tests/approval.rs     # end-to-end public-API tests + golden vectors
```
