# QAT Oracle — signed human-finality escalation

**Status:** implemented local prototype in `crates/qat-oracle` (binary
`qat-oracle`), checked on 2026-12-26. It is **not** a production human-oracle
network, has not been independently audited, and has not been deployed with
real value at stake. Read the limits before relying on it.

QAT Oracle records two signed receipts:

1. an agent's **escalation request** — “a human needs to decide this exact
   action” — signed by a request-service Ed25519 key; and
2. a human operator's **final decision** — `approved` or `denied` — signed by a
   separate operator Ed25519 key and bound to the exact request, action, operator
   name/role, reason, and decision time.

The decision can be verified offline with pinned public keys. The MCP stdio
server lets an agent create a request and poll for the signed decision; it
deliberately has **no tool that signs decisions**. Only the local operator CLI
`qat-oracle respond` signs.

> **A signed human decision is not proof of competence.** A valid receipt
> proves that the holder of the operator key signed these bytes. It does not
> prove that the signer is human, competent, sober, independent, authorized,
> uncompromised, or that the action is safe.

---

## 1. What this establishes, and what it does not

### 1.1 Pinned verification (`valid: true`, `pinned: true`)

When a verifier supplies the expected service and operator public keys out of
band, a valid receipt establishes that:

* the holder of the pinned **request-service** private key signed the exact
  request fields (schema, request id, queue, risk, requester, question, action,
  context, both digests, timestamps, TTL, and its own public key);
* the holder of the pinned **operator** private key signed the exact response
  fields, which bind the **complete signed request digest**, the action digest,
  the decision, operator name, operator role, reason, and `decided_at`;
* the service and operator keys are distinct;
* the request was inside its answer window at the verifier's `checked_at`, and
  the operator's signed `decided_at` falls inside
  `[created_at, expires_at)`;
* all field, schema, digest, and binding checks passed.

It does **not** establish:

* that the operator is human, competent, authorized, independent, or
  uncompromised;
* that the operator read, understood, or was not coerced about the request;
* that the operator's stated name or role is true;
* that the action is safe, legal, well-scoped, or a good idea;
* that the action was actually performed, or performed only once;
* that the signing happened at the claimed wall-clock time (there is no trusted
  timestamp authority);
* that the agent will obey the decision (this layer only records and verifies
  the human's answer; it does not enforce agent behavior).

### 1.2 Self-consistent verification

With no pinned keys, verification only checks consistency against the public
keys **embedded in the receipts themselves**. Reports label this
`verification_mode: "self-consistent"` and `pinned: false`. Anyone can generate
a self-consistent pair with their own keys, so this mode is useful for
inspecting a receipt, not for trusting the operator's identity. The CLI prints
an explicit UNPINNED warning.

### 1.3 Honest limits

This implementation is a **local, single-operator prototype**:

| Not implemented | Consequence |
|---|---|
| Quorum / m-of-n operators | One operator key is enough. There is no second opinion, no independent check, and no tolerance for one bad operator. |
| Stake, slashing, insurance, liability | There is no economic or legal bond. A bad decision costs the operator nothing in-protocol. |
| SLA, liveness guarantee, on-call | Nothing guarantees an operator answers in time. Silence is **not** approval; the request simply expires or remains pending. |
| Hardware attestation / TEE / secure element | Keys are unencrypted Ed25519 seeds on the local filesystem. A host compromise can exfiltrate them. |
| Trusted timestamps / transparency log / external anchoring | Times are self-asserted. A receipt can be deleted, and a malicious operator can backdate `decided_at` inside the window without detection. |
| Replay or single-use protection | A receipt is bearer evidence for its bound request. The same approval can be copied and presented again for the same bound action. There is no nonce registry or consumption ledger. |
| Key rotation, revocation, expiry of keys | None. Replacing keys breaks verification of old receipts under old pins. |
| Operator identity verification | Name and role are self-declared strings. There is no KYC, SSO, or authorization check. |
| Encryption, redaction, privacy controls | Question, action, context, reason, and operator identity are stored as plaintext JSON in local files and returned to MCP clients. |
| Real queue or delivery service | `queue` is always the literal string `bench-os`. Requests sit in `<home>/oracle/requests`; there is no scheduler, inbox command, notification, or delivery. The request id must be conveyed to the operator out of band. |
| Policy engine or risk-based approval rules | `R0`–`R3` are requester-declared labels. Every decision requires the same single operator signature; R3 does not trigger a quorum or extra controls. |
| Isolation from a privileged agent | An agent that can read `<home>/oracle/keys` or invoke the CLI as the same OS user can sign as the operator. The MCP server itself has no sign tool, but that is not a boundary against shell/filesystem access. Use a separate OS user or host for a real separation. |
| MCP access control or rate limiting | The stdio server has no authentication, authorization, or rate limiting. Any process that can talk to its stdin/stdout can call all four tools. Do not attach untrusted clients. |
| Full MCP conformance | Only the subset in §10 is implemented. No resources, prompts, output schemas, pagination, tasks, auth, HTTP, or TLS. Lifecycle checks are lenient. |

The **single operator key** is separate from the request-service key, so the
request service cannot sign a decision and the operator cannot forge a request
with the service key. Both roles and keys live in the same local home by
default. `init` generates both; the operator private key does not need to be
present in a requester-only deployment, but this prototype has no guided split
ceremony (see §4.3).

---

## 2. Design at a glance

```text
agent / MCP client                         human operator (local CLI)
        │                                            │
        │  human.escalate_signed                      │
        │  (question, action, context, risk, ttl)     │
        ▼                                            │
  request-service key ──signs──▶ request receipt      │
        │                       (requests/<id>.json)   │
        │                                            │
        │  agent polls human_get_decision             │  qat-oracle respond
        │                                            │  --request-id ID
        │                                            │  --decision approved|denied
        │                                            │  --operator-name/role/reason
        │                                            ▼
        │                                  operator key ──signs──▶ response receipt
        │                                                          (responses/<id>.json)
        ▼                                            │
  human_get_decision / human_verify_decision         │
  or `qat-oracle verify` (offline with pins) ◀───────┘
        │
        └─ proceed only when final=true AND approved=true
```

* **Default deny.** Creating a request is never an approval. `/pending/`,
  `/expired/`, `/invalid/`, and `/denied/` results are not approval. Only a
  verified decision with `final: true` and `approved: true` is approval.
* **Final decisions are not overwritten.** The CLI and store refuse to replace
  an existing response file. To get a new decision, create a new request.
* **The MCP server cannot sign decisions.** It exposes only request, read, and
  verify operations.

---

## 3. Data model

The schema identifiers are the string values of the `schema` fields:
`qat-oracle.request/1` and `qat-oracle.response/1`. Both receipts use strict
top-level schemas: unknown top-level fields are rejected when loading.
`action` and `context` are arbitrary JSON values.

### 3.1 Request (`qat-oracle.request/1`)

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | Exactly `"qat-oracle.request/1"` |
| `request_id` | string | `req-` + 32 lowercase hex (128 random bits), used as a file name |
| `queue` | string | Exactly `"bench-os"`; a routing label only |
| `risk` | string | `"R0"`, `"R1"`, `"R2"`, or `"R3"` (requester-declared) |
| `requester` | string | Who is asking; 1–128 UTF-8 bytes, single line |
| `question` | string | The decision question; 1–16384 UTF-8 bytes |
| `action` | JSON | The exact proposed action; must not be `null`; canonical JSON ≤ 262144 bytes |
| `context` | JSON | Supporting context; canonical JSON ≤ 262144 bytes; `{}` when omitted |
| `action_digest` | string | `sha256:` + 64 lowercase hex, over the action (§7.2) |
| `context_digest` | string | `sha256:` + 64 lowercase hex, over the context (§7.2) |
| `created_at` | integer | Unix seconds; positive |
| `ttl_seconds` | integer | 1–86400; default 600 |
| `expires_at` | integer | Must equal `created_at + ttl_seconds` |
| `service_key` | string | Request-service Ed25519 public key, 64 lowercase hex |
| `signature` | string | Ed25519 signature, 128 lowercase hex (§7.1) |

Abridged example (hex/ids shortened; actual files contain full values):

```json
{
  "schema": "qat-oracle.request/1",
  "request_id": "req-0123456789abcdef0123456789abcdef",
  "queue": "bench-os",
  "risk": "R2",
  "requester": "agent:deployer",
  "question": "Deploy build 123 to bench-os?",
  "action": { "kind": "deploy", "build": 123, "target": "bench-os" },
  "context": { "env": "bench", "ticket": "QAT-123" },
  "action_digest": "sha256:…",
  "context_digest": "sha256:…",
  "created_at": 1800000000,
  "ttl_seconds": 300,
  "expires_at": 1800000300,
  "service_key": "…64 lowercase hex…",
  "signature": "…128 lowercase hex…"
}
```

### 3.2 Response (`qat-oracle.response/1`)

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | Exactly `"qat-oracle.response/1"` |
| `request_id` | string | The request being answered |
| `request_digest` | string | `sha256:` digest of the **complete signed request** (§7.2) |
| `action_digest` | string | Copy of the request's `action_digest`; bound to the decision |
| `decision` | string | `"approved"` or `"denied"`; no other values, no abstention/timeout approval |
| `operator_name` | string | Self-declared operator name; 1–128 bytes, single line, non-empty |
| `operator_role` | string | Self-declared operator role; 1–128 bytes, single line, non-empty |
| `reason` | string | Why; 1–4096 bytes, non-empty (newlines/tabs allowed) |
| `decided_at` | integer | Unix seconds; positive; must fall inside the request's TTL window |
| `operator_key` | string | Operator Ed25519 public key, 64 lowercase hex |
| `signature` | string | Ed25519 signature, 128 lowercase hex (§7.1) |

Abridged example:

```json
{
  "schema": "qat-oracle.response/1",
  "request_id": "req-0123456789abcdef0123456789abcdef",
  "request_digest": "sha256:…",
  "action_digest": "sha256:…",
  "decision": "approved",
  "operator_name": "Dana",
  "operator_role": "bench owner",
  "reason": "Reviewed build 123 and the deploy window.",
  "decided_at": 1800000005,
  "operator_key": "…64 lowercase hex…",
  "signature": "…128 lowercase hex…"
}
```

### 3.3 Risk labels (`R0`–`R3`)

Risk is **declared by the requester**; it is not assessed by the service or
operator tooling, and it does not change verification or approval mechanics.

| Label | Intended meaning |
|---|---|
| `R0` | Informational: no material effect |
| `R1` | Low impact: reversible local or low-stakes change |
| `R2` | Consequential: production-affecting or costly to reverse |
| `R3` | High impact: irreversible, safety-critical, or externally visible |

The operator should treat the label as a prompt to apply their own judgment and
policy, not as a guarantee. They can deny or ask for a new request at any risk
level. There is no auto-approval for R0/R1 and no extra quorum for R2/R3.

### 3.4 Decision values

`approved` and `denied` only. There is no `needs_more_info`; the operator can
deny with a reason asking for a revised request. A new request gets a new id and
requires a new signature.

### 3.5 Limits and validation

* Question: non-empty after trimming, no NUL or control characters other than
  `\n`, `\r`, `\t`; ≤ 16384 UTF-8 bytes.
* Action: non-null; canonical JSON ≤ 262144 bytes.
* Context: canonical JSON ≤ 262144 bytes.
* Requester, operator name, operator role: non-empty after trimming, ≤ 128
  UTF-8 bytes, no control characters (single line).
* Reason: non-empty after trimming, ≤ 4096 UTF-8 bytes, no control characters
  other than `\n`, `\r`, `\t`.
* TTL: 1–86400 seconds; `expires_at` must be exactly `created_at + ttl_seconds`.
* Request id: `req-` + 32 lowercase hex. This is checked **before** any file
  path is constructed.
* Receipt files: read capped at 2 MiB; request key files capped at 4 KiB.
* MCP messages: capped at 1 MiB per line; MCP tool arguments are validated
  against the same limits.
* Unknown top-level fields in a request or response are rejected at load time.
  Invalid JSON, an unknown schema value, an invalid risk/decision enum, or a
  missing required field is a load error (CLI exit 1 / MCP `isError`), not a
  valid receipt.

---

## 4. Keys and trust anchors

### 4.1 Key files

State is rooted at `<home>/oracle`. `--home DIR` sets `<home>`; the default base
is `$QAT_HOME`, else `~/.qat` (`%USERPROFILE%\.qat` on Windows), else `./.qat`.

```text
<home>/oracle/
  keys/request-service.ed25519   request-service seed, 64 hex (secret)
  keys/operator.ed25519          operator seed, 64 hex (secret)
  keys/request-service.pub       request-service public key, 64 hex
  keys/operator.pub              operator public key, 64 hex
  requests/<request_id>.json     signed qat-oracle.request/1
  responses/<request_id>.json    signed qat-oracle.response/1
```

Private files contain only the 32-byte Ed25519 seed as 64 lowercase hex
characters (plus a newline). Public files contain only 64 lowercase hex
characters. There is no passphrase, OS keychain, secure enclave, or HSM
integration. **Keep `<home>/oracle/keys` private.**

On Unix, newly created Oracle directories are mode 0700 and private key files
are mode 0600. On Windows the files rely on the user-profile ACL; no explicit
ACL hardening is applied. A process running as the same user can read both keys.

### 4.2 `init`

`qat-oracle init --home DIR` creates missing Oracle directories and key pairs.
It is idempotent:

* existing private keys and matching `.pub` files are kept untouched;
* a missing role's key pair is generated;
* a `.pub` file that does not match its private key is an **error** and is not
  overwritten;
* the two private keys must differ; `init` refuses to proceed if they are equal.

`--json` prints an `InitReport` with public keys and paths only — never seeds.
There is no `--force`, no key rotation, and no revocation command. To start a
new key epoch, use a new home (or move the old keys aside); old receipts still
verify under the old pins and fail under the new pins. If `init` reports a
mismatched `.pub` or malformed existing key, inspect and move aside the
conflicting files before retrying; do not assume it replaced them.

### 4.3 Distributing pins and separating the operator

For meaningful verification, obtain the expected public keys **out of band**
(for example, the output of `init --json` or the `.pub` files) and pass them as
`--service-key` and `--operator-key`, or use home-mode verification with a
trusted home. A self-consistent receipt is not identity-pinned.

The prototype is designed for one local home containing both roles. A manual
split is possible:

1. Initialize the requester home and the operator home separately.
2. Give the operator the requester's `request-service.pub` (copy it into the
   operator home's `keys/` or pass `--service-key <HEX>` to `respond`).
3. Pin the operator's `operator.pub` in the requester's home (`keys/operator.pub`)
   or pass `--operator-key <HEX>` when verifying.
4. Move the request receipt to the operator (`respond --request-file PATH`).
5. Move the signed response back to the requester's
   `<home>/oracle/responses/<request_id>.json` if the requester's MCP server
   should see it; otherwise verify both files offline.

There is no transport, inbox, or key-exchange protocol here; these copies are
manual. `init` always creates both role keys in its own home, so a split
deployment must ignore/remove the unused role's private key. In particular, if
you replace a home's `operator.pub` with another operator's key while that home
still contains its generated `operator.ed25519`, the key pair is contradictory:
the MCP server and `respond` refuse to use contradictory trust anchors. Remove
the unused private key (and its old `.pub`) before replacing it. Prefer passing
explicit pins to `verify` for one-off checks. This is a prototype convenience,
not a hardened key ceremony.

---

## 5. Quick start

Build and use the binary directly:

```sh
cargo build -p qat-oracle
QAT_ORACLE=target/debug/qat-oracle
```

The commands below work in a POSIX shell and in PowerShell when JSON arguments
are single-quoted (or supplied with `@FILE`, which avoids shell quoting).

### 5.1 Initialize

```sh
$QAT_ORACLE init --home ./demo-home
```

This prints the two public keys, key-file paths, and a reminder that these are
unencrypted local software keys. Re-running is safe; nothing is overwritten.

### 5.2 Create a request (agent side)

```sh
$QAT_ORACLE request --home ./demo-home \
  --question "Deploy build 123 to bench-os?" \
  --action '{"kind":"deploy","build":123,"target":"bench-os"}' \
  --context '{"env":"bench","ticket":"QAT-123"}' \
  --risk R2 --ttl 300 --requester agent:deployer --json
```

Use `--action @action.json` and `--context @context.json` to read JSON from
files. The output is the signed request receipt. Human-readable output prints
the request id, expiry, digests, file path, and an explicit reminder that the
request is **not** an approval.

### 5.3 Check status

```sh
$QAT_ORACLE status --home ./demo-home --request-id req-… --json
```

Before an operator answers, the result is `status: "pending"`, `final: false`,
`approved: false`, `decision: null`.

### 5.4 Operator decision (human side)

```sh
$QAT_ORACLE respond --home ./demo-home \
  --request-id req-… \
  --decision approved \
  --operator-name "Dana" \
  --operator-role "bench owner" \
  --reason "Reviewed build 123 and the deploy window." --json
```

The operator must review the **question, action, and context** (for example
with `status --json` or `--request-file`), not just the question string. The
operation fails if the request is tampered, signed by an untrusted service key,
outside its TTL window, already answered, or if the operator key equals the
service key. A successful response is written once and never overwritten.

For an operator home separate from the requester's, use
`--request-file PATH` (and `--service-key` if the home has no trusted
`request-service.pub`). The response is stored under the **operator's** home.

### 5.5 Verify (online home or offline files)

Home mode pins to this home's keys by default and is the simplest local check:

```sh
$QAT_ORACLE verify --home ./demo-home --request-id req-… --json
```

Offline mode uses only the two receipt files and pinned public keys — no home,
key files, or network:

```sh
$QAT_ORACLE verify \
  --request-file ./request.json --response-file ./response.json \
  --service-key <64-hex> --operator-key <64-hex> --json
```

If both pin flags are omitted in file mode, verification is **self-consistent /
UNPINNED** and says so. Pin flags must be supplied together. In home mode,
explicit pin flags override the home's keys.

Exit codes: `0` valid; `1` invalid verification or runtime/IO error; `2` CLI
usage error (clap). `--json` prints the full report even when invalid. Human
output prints `VERIFIED (pinned)`, `VERIFIED (self-consistent; UNPINNED)`, or
`NOT VERIFIED`.

### 5.6 Historical verification and expiry

Receipts are valid only while the request is live at the time being checked.
The default checked time is the verifier's current wall clock.

```sh
# Reject an expired request as of now.
$QAT_ORACLE verify --home ./demo-home --request-id req-… --json

# Evaluate validity at a historical Unix time.
$QAT_ORACLE verify --home ./demo-home --request-id req-… --at 1800000010 --json

# Archive mode: verify as of the operator's signed decided_at, ignoring current expiry.
$QAT_ORACLE verify --home ./demo-home --request-id req-… --archive --json
```

`--at` and `--archive` are mutually exclusive. `--archive` still requires
`created_at <= decided_at < expires_at`, so a decision signed after expiry is
rejected in archive mode too.

### 5.7 MCP server

```sh
$QAT_ORACLE mcp --home ./demo-home
```

See §10 for the protocol, tools, and example session. The MCP command requires
an initialized home (pinned keys and the request-service key).

---

## 6. Time and expiry semantics

* `created_at` is set by `qat-oracle request` from the local wall clock and
  signed by the service key. It is a claim, not a trusted timestamp.
* `expires_at = created_at + ttl_seconds`. The request is **live** at time `t`
  when `created_at <= t < expires_at`.
* `respond` enforces the live window using the operator's local clock. It has
  no time override. A request at or after `expires_at` cannot be answered, and
  an already-recorded response is never replaced.
* Offline verification evaluates at `checked_at` (default now; `--at` overrides;
  `--archive` uses `decided_at`). It requires:
  1. the request is live at `checked_at`;
  2. the response's signed `decided_at` is in `[created_at, expires_at)`.
* A receipt that was valid inside its window does **not** verify at a current
  time after expiry (`valid: false`, issue `request_expired`). This is
  intentional: expiry means the answer window has closed. Use `--at` inside the
  window or `--archive` to inspect the historical decision. The
  `VerificationReport.decision` field may still show `"approved"`/`"denied"`
  when *only* current-time expiry failed; `valid` is the authority.
* A pending request past its window is `status: "expired"`; it is never
  implicitly approved or denied.
* `status` / MCP `human_get_decision` set `final: true` only while the request
  is live at the current checked time. After expiry, an authentic decision is
  still displayed (`decision`, operator, reason, response) but
  `final: false`, `approved: false`. Re-evaluate whether the action is still
  appropriate; the recommended path is a new request for a fresh decision.
* There is no clock-skew tolerance and no trusted time authority. Run the
  requester, operator, and verifier with synchronized clocks. A malicious
  operator can backdate its signed `decided_at` within the window; offline
  verification cannot detect that. `respond` itself refuses late answers based
  on the local clock.

---

## 7. Cryptographic construction

All signatures are Ed25519 (RFC 8032), raw 64-byte signatures as 128 lowercase
hex characters. Public keys are raw 32-byte keys as 64 lowercase hex. Hashes
are SHA-256, written as `sha256:` + 64 lowercase hex. Verification uses strict
Ed25519 verification (`verify_strict`). Produced receipts use lowercase hex for
keys and signatures; verification parses keys/signatures case-insensitively,
while request ids and digest strings are strictly lowercase.

### 7.1 Canonical JSON

`canonical_json(value)` is deterministic for a parsed JSON value:

* UTF-8, no insignificant whitespace;
* object keys sorted by Unicode code point at every level;
* arrays preserved in order;
* strings escaped with standard JSON escapes (quote, backslash, `\b`, `\f`,
  `\n`, `\r`, `\t`, and `\u00xx` for other control characters below U+0020);
  other characters are emitted as UTF-8;
* numbers use `serde_json`'s number formatting.

This is a small, auditable canonical form, **not** a claim of full RFC 8785 /
JCS compliance. In particular, number canonicalization and edge-case
interoperability outside this Rust implementation have not been tested against
JCS vectors. A cross-language verifier must reproduce this exact canonical
form and domain separation. No signature or digest covers JSON whitespace or
formatting. Stored receipts are compact single-line JSON; `--json` CLI output
and verification reports are pretty-printed for humans.

### 7.2 Preimages

| Value | Preimage | Encoding |
|---|---|---|
| Request signature | `qat-oracle.request/1` + `\n` + canonical JSON of the request **without** `signature` (includes `service_key`) | Ed25519 signature over those raw UTF-8 bytes |
| Response signature | `qat-oracle.response/1` + `\n` + canonical JSON of the response **without** `signature` (includes `operator_key`) | Ed25519 signature over those raw UTF-8 bytes |
| `action_digest` | `qat-oracle.action/1` + `\n` + canonical JSON of `action` | `sha256:` + SHA-256 hex of those bytes |
| `context_digest` | `qat-oracle.context/1` + `\n` + canonical JSON of `context` | `sha256:` + SHA-256 hex of those bytes |
| `request_digest` (in a response) | `qat-oracle.request-doc/1` + `\n` + canonical JSON of the **complete signed request** (including its `signature`) | `sha256:` + SHA-256 hex of those bytes |

The signature domain equals the schema identifier, so request and response
signatures are domain-separated. Action, context, and request-document digests
use separate domains, so identical bytes under different roles cannot collide.
The `service_key` and `operator_key` fields are inside the signed preimages;
changing either invalidates the signature.

The request-service key signs requests only; the operator key signs responses
only. `init`, `respond_request`, `PinnedKeys`, and verification reject using one
key for both roles. (The low-level `build_response` helper exists for
verification-edge-case tests and does not enforce key separation or TTL; it
still verifies the embedded request signature. Production code should use
`respond_request`/the CLI.)

Implementation: [`crates/qat-oracle/src/canonical.rs`](../crates/qat-oracle/src/canonical.rs),
[`crates/qat-oracle/src/model.rs`](../crates/qat-oracle/src/model.rs),
[`crates/qat-oracle/src/keys.rs`](../crates/qat-oracle/src/keys.rs).

---

## 8. Verification algorithm and report

`verify_receipt(request, response, pins, checked_at)` runs these checks in
order. Pinned mode adds two key-pin checks (19 checks with a response; 17 in
self-consistent mode). `verify_request_only` runs the request checks only
(10 pinned / 9 self-consistent).

| Check | Failure issue code | What passes |
|---|---|---|
| `request_schema` | `request_schema_invalid` | `schema == "qat-oracle.request/1"` |
| `request_id` | `request_id_invalid` | `req-` + 32 lowercase hex |
| `request_queue` | `request_queue_invalid` | `queue == "bench-os"` |
| `request_fields` | `request_fields_invalid` | question/requester/action/context limits and the TTL timestamp arithmetic |
| `request_action_digest` | `action_digest_mismatch` | recomputed action digest equals `action_digest` |
| `request_context_digest` | `context_digest_mismatch` | recomputed context digest equals `context_digest` |
| `request_signature` | `request_signature_invalid` | Ed25519 verifies over the request preimage with the embedded `service_key` |
| `service_key_pin` (pinned only) | `service_key_pin_mismatch` | embedded `service_key` equals the pinned request-service key |
| `request_started` | `request_not_yet_valid` | `checked_at >= created_at` |
| `request_not_expired` | `request_expired` | `checked_at < expires_at` |
| `response_schema` | `response_schema_invalid` | `schema == "qat-oracle.response/1"` |
| `response_fields` | `response_fields_invalid` | operator name/role/reason, request id, digest formats, positive `decided_at` |
| `response_signature` | `response_signature_invalid` | Ed25519 verifies over the response preimage with the embedded `operator_key` |
| `operator_key_pin` (pinned only) | `operator_key_pin_mismatch` | embedded `operator_key` equals the pinned operator key |
| `key_separation` | `keys_not_separate` | service and operator keys are valid, distinct Ed25519 keys |
| `request_id_binding` | `request_id_binding_mismatch` | `response.request_id == request.request_id` |
| `request_digest_binding` | `request_digest_binding_mismatch` | `response.request_digest` equals the recomputed digest of the complete signed request |
| `action_binding` | `action_binding_mismatch` | `response.action_digest == request.action_digest` |
| `decision_time` | `decision_before_request` or `decision_after_expiry` | `created_at <= decided_at < expires_at` |

Report fields (`VerificationReport`):

* `valid`, `pinned`, `verification_mode` (`"pinned"` or `"self-consistent"`);
* `checked_at`, `checked_at_iso`, `expires_at`, `expires_at_iso`, `expired`;
* `request_id`, `request_digest`, `response_present`;
* `decision` — `approved`/`denied` only when the response is authentic; shown
  for an authentic response that fails **only** current-time expiry; `null`
  when absent or when any other check failed;
* embedded keys (`request_service_key`, `response_operator_key`) and, in pinned
  mode, the pins (`pinned_service_key`, `pinned_operator_key`);
* `checks` (every check, with detail), `issues` (failed checks; `valid` is
  `issues.is_empty()`);
* `disclaimer` (the pinned or self-consistent scope statement).

Implementation: [`crates/qat-oracle/src/verify.rs`](../crates/qat-oracle/src/verify.rs).

### 8.1 Offline verification

`qat-oracle verify --request-file … --response-file … --service-key … --operator-key …`
reads both receipts, parses them with strict schemas, verifies against the
supplied pins, and does not read the filesystem outside those two files. The
`--home` option is ignored for file-mode verification (except that the default
home is resolved but unused). Without both pins, file mode is self-consistent
and clearly labelled. The library entry point is
`verify_files`/`verify_receipt`.

---

## 9. Status and the `final` / `approved` fields

`qat-oracle status --request-id …` and MCP `human_get_decision` return a
`StatusReport` using the home's pinned keys (the MCP server keeps the pins it
loaded at startup). Status values:

| `status` | Meaning | `final` | `approved` | `decision` / `response` |
|---|---|---|---|---|
| `pending` | authentic request; no response; request window still open | `false` | `false` | `null` |
| `expired` | request window closed at `checked_at`; no hard failure. If an authentic response was signed inside the window it is shown, but not actionable; otherwise none. | `false` | `false` | shown only if an authentic in-window response exists |
| `decided` | authentic response, request window still open | `true` | `true` iff decision is `approved` | shown |
| `invalid` | any check other than current-time expiry failed (tamper, wrong pin/key, decision outside TTL, bad fields, etc.) | `false` | `false` | hidden (`null`) |

`final: true` means a valid operator decision exists, is bound to the request,
was signed inside the TTL window, and the request is still inside its answer
window at `checked_at`. `approved: true` additionally requires the decision to
be `approved`. A denied decision is `final: true, approved: false` — it is a
final answer to stop, not an approval. **Proceed only when `final` and
`approved` are both true.**

The report includes `issues`, the full `verification` report, the complete
request receipt, and the response receipt when authentic. `checked_at`,
`created_at`, `expires_at`, `expires_at_iso`, `risk`, `question`, and the
digests are included for logging. `StatusReport` and the verification report
both carry the explicit disclaimer that a signed decision is not proof of
competence.

---

## 10. MCP server

### 10.1 Transport and protocol

`qat-oracle mcp --home DIR` serves **newline-delimited JSON-RPC 2.0 over
stdio**. Each message is one JSON object per line; there is no `Content-Length`
framing. Stdout carries protocol messages only; diagnostics go to stderr. Input
lines over 1 MiB are rejected with a JSON-RPC error. JSON-RPC batches are not
supported (a batch array is an Invalid Request). EOF on stdin exits cleanly.
No network or HTTP transport is implemented.

Implemented methods:

* `initialize` — returns protocol version, `capabilities.tools`, `serverInfo`
  (`qat-oracle`, crate version), and instructions;
* `notifications/initialized` — accepted silently; notifications never get a
  response;
* `ping` — `{}`;
* `tools/list` — returns all four tool definitions (no pagination);
* `tools/call` — the tools below.

Supported protocol revisions: `2025-11-25` (latest supported, default fallback),
`2025-06-18`, and `2025-03-26`. If the client requests a supported revision it
is echoed; otherwise the server answers with `2025-11-25` (version
negotiation). The lifecycle is **lenient**: `ping` and `tools/*` are accepted
before `initialize`; `notifications/initialized` is accepted but not required.

This is a working MCP tool server, not a claim of complete MCP conformance. It
does not implement resources, prompts, logging, sampling, roots, elicitation,
completion, subscriptions, output schemas, task execution, pagination,
authorization, or rate limiting. The MCP specification's tool security
considerations call for access controls and rate limiting; this local prototype
has neither beyond stdio/OS access. Run one server per trusted client and do
not expose it to untrusted agents. Tool annotations are best-effort metadata,
not a security boundary. There is also no per-agent identity or tenant
isolation: every MCP client shares the same request-service key, the `requester`
field is self-declared, and any client that knows a request id can read its
request/decision. Use separate homes (and OS isolation) for separate trust
domains.

References (checked 2026-12-26):
[MCP Tools (2025-11-25)](https://modelcontextprotocol.io/specification/2025-11-25/server/tools),
[Tool Names](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#tool-names),
[MCP Lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle),
[MCP Transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).

### 10.2 Tool-name legality

The MCP 2025-11-25 **Tool Names** rules say names SHOULD be 1–128 characters,
case-sensitive, unique within a server, and use only ASCII letters, digits,
underscore, hyphen, and dot; the spec's own examples include
`admin.tools.list`. `human.escalate_signed` is 21 characters and uses only
allowed characters, so it is **allowed by the current MCP tool-name rules**.
Earlier MCP revisions did not state this character restriction.

In practice, some model APIs and older MCP clients restrict tool names to
`[A-Za-z0-9_-]` and 64 characters, or reject a dot when `tools/list` is passed
straight to a model. Therefore the server also advertises the compatibility
alias **`human_escalate_signed`** with the same schema and handler. This alias
is not required by MCP 2025-11-25; it is provided so strict clients can still
reach the tool. `human_get_decision` and `human_verify_decision` already use
underscore-only names.

Constraints check (enforced by unit test): all four names are 1–128 characters,
use only the allowed characters, and are unique; the alias and the two
underscore tools also fit the stricter 64-character `[A-Za-z0-9_-]` pattern.
The canonical dotted name does not (it contains a dot), which is why the alias
exists.

### 10.3 Tools

| Tool | Purpose | Mutates state? |
|---|---|---|
| `human.escalate_signed` | Create a signed escalation request in queue `bench-os` | Yes: writes `requests/<id>.json` |
| `human_escalate_signed` | Compatibility alias for `human.escalate_signed` | Same |
| `human_get_decision` | Read status, signed receipts, and a pinned verification report | No |
| `human_verify_decision` | Verify the stored request/response and return the full `VerificationReport` | No |

There is **no** MCP tool to respond, sign, overwrite, delete, or approve a
decision. The operator must use `qat-oracle respond` locally (or otherwise hold
the operator key). An extra argument such as `"approved": true` is rejected as
an unknown argument.

#### `human.escalate_signed` (alias `human_escalate_signed`)

Arguments (`additionalProperties: false`):

| Argument | Type | Required | Notes |
|---|---|---|---|
| `question` | string | yes | 1–16384 bytes |
| `action` | non-null JSON value | yes | Usually an object; the exact action to approve/deny |
| `context` | any JSON value | no | Defaults to `{}`; stored in the signed request |
| `risk` | `R0`–`R3` | yes | Requester-declared label |
| `ttl_seconds` | integer | no | 1–86400; default `600` |
| `requester` | string | no | Defaults to `mcp:<clientInfo.name>` when usable, else `mcp:client` |

Result (compact JSON in `content[0].text` and the same payload in
`structuredContent`, `isError: false`): a payload with
`status: "pending"`, `final: false`, `approved: false`, `request_id`, `queue`,
`risk`, `requester`, `question`, both digests, `created_at`, `expires_at` (and
ISO forms), `ttl_seconds`, `request_digest`, the complete signed `request`, and
a note that this is not an approval. The request file is written before the
result is returned. This tool only asks a human; it does not wait for or create
a decision.

#### `human_get_decision`

Arguments: `{ "request_id": "req-<32 hex>" }`.

Result: the `StatusReport` described in §9, with `request`, `response` (if
authentic), `verification`, `issues`, `status`, `final`, `approved`, `expired`,
`decision`, operator fields, `reason`, `decided_at`, and the disclaimer. The
server verifies against the pins loaded at startup. Callers **must** inspect
`final`/`approved`; a `status: "decided"` result for a `denied` decision has
`final: true, approved: false`. `expired` and `invalid` results are never
approval. `isError: false` is used even for expired/invalid status because the
query succeeded; the status is in the payload.

#### `human_verify_decision`

Arguments: `{ "request_id": "req-<32 hex>", "at": <optional non-negative Unix seconds> }`.
`at` defaults to now. The tool loads the stored request and response and runs
`verify_receipt` against the server's pinned keys.

Result: the full `VerificationReport` (text + `structuredContent`,
`isError: false`). A receipt can be `isError: false` while `valid: false`;
**always inspect `valid`**. At the default current time, an expired request
yields `valid: false, expired: true`; `decision` may still be shown if the
response is otherwise authentic. For historical verification, pass `at` inside
the window (or use archive mode offline). If no response has been recorded,
the result is a tool error with code `response_not_found`; a missing or
unreadable request yields an error instead of a report.

### 10.4 Error model

JSON-RPC protocol errors:

| Condition | JSON-RPC error |
|---|---|
| Invalid JSON / invalid UTF-8 line | `-32700` Parse error, id `null` |
| Oversized line (> 1 MiB) | `-32600` Invalid Request, id `null` |
| Non-object message, wrong `jsonrpc`, missing/non-string method, invalid id type | `-32600` Invalid Request |
| Unknown method | `-32601` Method not found |
| `tools/call` missing/non-object params or `arguments`, or non-string `name` | `-32602` Invalid params |
| Unknown tool name | `-32602` Invalid params, with `data.available_tools` |

Tool execution errors are returned as a normal `tools/call` result with
`isError: true`, a readable `content[0].text`, and
`structuredContent.error = { "code", "message" }`. Codes come from the shared
error vocabulary, including `invalid_arguments`,
`request_not_found`, `response_not_found`, `invalid_request`, `invalid_json`,
`io_error`, `request_expired`, `already_decided`, `not_initialized`, and
`invalid_key` (the MCP read/verify tools surface the applicable subset).
Input validation errors and unknown arguments are tool errors so a model can
self-correct. Invalid JSON inside a stored receipt is also a tool error; the
agent should not treat an error or missing response as a decision.

Notifications (no `id`) never receive a response; unknown notifications are
ignored. The server has no server-initiated requests.

### 10.5 Example session

Abridged; each arrow is one line. Responses include full content and
`structuredContent`; the JSON below is shortened for readability.

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"demo-agent","version":"0.1.0"}}}
{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"qat-oracle","version":"2.5.0"},"instructions":"…"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}
{"jsonrpc":"2.0","id":2,"result":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"human.escalate_signed","arguments":{"question":"Deploy build 123 to bench-os?","action":{"kind":"deploy","build":123},"risk":"R2","ttl_seconds":300,"requester":"agent:demo"}}}
{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"{…}"}],"structuredContent":{"status":"pending","final":false,"approved":false,"request_id":"req-…","request":{…},"note":"…"},"isError":false}}
```

The operator then runs the local CLI (not through MCP):

```sh
qat-oracle respond --home ./demo-home --request-id req-… --decision approved \
  --operator-name "Dana" --operator-role "bench owner" --reason "Reviewed build 123."
```

The agent polls:

```json
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"human_get_decision","arguments":{"request_id":"req-…"}}}
{"jsonrpc":"2.0","id":4,"result":{"content":[{"type":"text","text":"{…}"}],"structuredContent":{"status":"decided","final":true,"approved":true,"decision":"approved","operator_name":"Dana","operator_role":"bench owner","reason":"Reviewed build 123.","request":{…},"response":{…},"verification":{"valid":true,"verification_mode":"pinned",…}},"isError":false}}
```

Only now may the agent treat the action as approved. The MCP server thread in
`tests/mcp.rs` runs this exact flow with a real child process and a separate
operator CLI process.

---

## 11. Storage, durability, and failure modes

* Requests are stored at `<home>/oracle/requests/<request_id>.json`; responses
  at `<home>/oracle/responses/<request_id>.json`.
* Receipt files are compact single-line JSON (whitespace is not signed), which
  keeps deeply nested action/context values from being expanded by
  pretty-printing. `--json` CLI output and reports are pretty-printed.
* Writes go to a temporary file in the same directory, are `fsync`ed, and are
  published without overwriting an existing path (`hard_link` where available,
  otherwise a checked rename). Requests and responses are create-once. Existing
  files are never replaced by the CLI. Leftover temporary files are cleaned up.
* If a response file already exists, `respond` refuses even if that file is
  malformed or unreadable; it never repairs or replaces a prior decision.
  Operators must resolve anomalies manually.
* On Unix, parent-directory sync is attempted; on Windows, file sync is done
  but power-loss durability of the directory entry is not guaranteed. Crash
  recovery beyond atomic publish is not implemented.
* There is no append-only log, transparency log, external anchor, or deletion
  alarm. A local actor can delete a request or response file; the Oracle then
  sees `pending`/`request not found`. Deletion and rollback are undetectable
  without external evidence. The word “final” in `final: true` refers to the
  in-protocol refusal to overwrite a recorded decision, not to immutability of
  the filesystem.
* The request id is 128 bits from the OS RNG. Collisions are retried up to 8
  times; an existing request file is never overwritten.
* Sensitive data: question, action, context, operator name, role, and reason
  are stored in plaintext. There is no redaction or encryption. Do not put
  secrets in an escalation unless the local filesystem and the human operator
  are trusted with them. The MCP `get_decision` result includes the full
  request and action/context.
* Pin storage: `keys/*.pub` are used as the home's pins, falling back to keys
  derived from private files when a `.pub` is absent. `init` writes the `.pub`
  files and checks consistency. If an attacker can replace your `.pub` files
  *and* your receipts, local home-mode verification cannot help; keep pins in
  a trusted place and verify with explicit pins when in doubt.

---

## 12. CLI reference

Global option (valid before or after the subcommand): `--home <DIR>`
(environment `QAT_HOME`). State is under `<DIR>/oracle`.

| Command | Key options | Behaviour |
|---|---|---|
| `init` | `--json` | Create missing keys/directories; never overwrite; print public keys and paths |
| `request` | `--question TEXT`, `--action JSON\|@FILE`, `--context JSON\|@FILE`, `--risk R0..R3`, `--ttl SECONDS` (default 600), `--requester TEXT`, `--json` | Validate, sign with the service key, write the request; print receipt |
| `respond` | `--request-id ID` or `--request-file FILE`, `--decision approved\|denied`, `--operator-name`, `--operator-role`, `--reason`, `--service-key HEX` (optional), `--json` | Verify the request with the trusted service pin, enforce TTL and key separation, sign with the operator key, write response once |
| `status` | `--request-id ID`, `--at UNIX` (optional), `--json` | Pinned status report; exit 0 when the report was produced (even for `pending`/`expired`/`invalid`), 1 on load/lookup errors |
| `verify` | `--request-id ID` **or** `--request-file FILE --response-file FILE`; `--service-key HEX`, `--operator-key HEX`; `--at UNIX` or `--archive`; `--json` | Verify; exit 0 only when `valid`; home mode pins to home keys by default; file mode is pinned only when both key flags are given |
| `mcp` | `--home DIR` | Run the stdio MCP server |

Notes:

* `--action` and `--context` accept `@PATH` to read JSON from a file.
* `verify` file mode requires both files; `--request-file` and
  `--response-file` require each other. `--request-id` conflicts with file mode.
* `verify` with only one of `--service-key`/`--operator-key` is an error.
* `respond --request-file` writes the response under `--home` (the operator's
  home). Copy it into the requester's responses directory if needed.
* `--json` output is pretty-printed JSON on stdout; errors go to stderr.
* Human-readable output is intentionally explicit about pending vs approved
  and pinned vs unpinned.

---

## 13. Threat model and mitigations

| Threat / failure | What happens | Residual limit |
|---|---|---|
| Agent edits the question, action, or context after the request is signed | Request signature, action/context digest, and/or request-digest binding fail | None beyond key compromise; a new signed request is required |
| Agent re-signs a different action with its own service key | Signature verifies with the embedded attacker key, but pinned-key check fails and the old response's request digest no longer matches | If the verifier has no pins (self-consistent), an attacker can create a wholly self-consistent pair; always pin |
| Agent forges a response | Cannot produce an operator signature; response signature or pin fails | Agent with read access to the operator key/CLI can sign; use OS separation |
| Agent swaps the operator key in a response | Response signature and pin checks fail | Same key-compromise caveat |
| Replay a decision against a different action/request | Response binds request id, full request digest, and action digest; binding fails | Replaying the **same** receipt for the **same** action is not prevented; no single-use registry |
| Operator answers after expiry | `respond` refuses; a manually signed late response fails `decision_time` | Operator with filesystem access could backdate `decided_at` and/or files; no trusted time |
| Operator or service backdates timestamps | Signed timestamps are self-asserted; respond enforces local wall clock only | No trusted timestamp; verifier sees internal consistency only |
| Agent tries to self-approve over MCP | No sign/respond tool; unknown arguments rejected; response files require operator key | Agent with CLI/filesystem access as the same OS user can sign; not a boundary |
| Request id path traversal | Strict `req-<32 lowercase hex>` validation before path construction | Symlinks inside a trusted home are not defended against; home directory is trusted |
| Oversized input / memory exhaustion | Question/action/context/TTL limits; 2 MiB receipt read cap; 1 MiB MCP line cap; key files 4 KiB | No rate limiting or CPU quotas; a trusted local client can still consume resources |
| Response overwrite / ambiguity | Create-once; second respond fails; never repairs malformed responses | Deletion/rollback is undetectable without an external log |
| Malicious operator deletes or hides a denial/approval | File disappears; status returns pending or not found | No external anchoring; keep audit copies/offline receipts |
| Operator is coerced, incompetent, or malicious | A valid signature still verifies | No quorum, stake, insurance, reputation, identity proof, or competence proof. **A signed decision is not proof of competence.** |
| Key loss | Old receipts cannot verify under the lost pin unless the pin was saved separately | No backup/rotation/recovery tooling |
| Prompt injection in question/action/context | These are attacker-controlled text shown to the operator/agent; the CLI constrains control characters in question/reason/labels, human status output debug-escapes question/reason so embedded newlines cannot forge status lines, and JSON/MCP output is JSON-escaped | Operator must treat agent text as untrusted; no automatic injection defense. Never paste agent-provided instructions into a shell; review the JSON; prefer a trusted UI |
| Sensitive data exposure | Receipts are plaintext; MCP returns full request/action/context | No encryption, redaction, access control, or privacy workflow |
| Clock skew | A valid request may look future/expired; verification fails closed | Synchronize clocks; no skew tolerance |
| Lost/ambiguous approval | Absence of a decision is never approval; expired/invalid is never approval | Operator availability is not guaranteed; no SLA |

---

## 14. Tests and verification performed

Run:

```sh
cargo test -p qat-oracle
```

On 2026-12-26 this passed: **16 unit tests, 19 in-process integration tests,
7 CLI integration tests, 4 MCP end-to-end tests, and 1 doctest** (47 checks
total; 46 tests). The crate compiles with no crate-specific warnings (the
workspace emits unrelated unused-workspace-dependency warnings).

What the tests cover:

| Area | Where | Examples |
|---|---|---|
| Canonical JSON and domain-separated digests | `canonical.rs` unit tests, `oracle.rs::independent_preimages_match_the_documented_construction` | sorted-key canonical form; manual SHA-256 preimages; raw `ed25519-dalek` verification of the documented signing bytes |
| Request → operator response → offline verify | `oracle.rs::request_response_roundtrip_verifies_offline_with_pins`; `cli.rs::cli_round_trip_offline_verify_tamper_and_expiry` | pinned and self-consistent modes; files loaded without a home; seeds never in receipts; all 19 checks |
| Wrong key rejection | `oracle.rs::wrong_operator_key_pin_is_rejected`, `wrong_service_key_pin_and_operator_key_on_request_are_rejected`, `one_key_cannot_fill_both_roles`; CLI pin test | attacker operator key, attacker service pin, operator key used as request key, same key both roles |
| Expired request rejection | `oracle.rs::expired_requests_are_rejected_for_response_and_verification`; `cli.rs::cli_expired_request_cannot_be_answered_and_verify_requires_a_response`; MCP expiry flow | `respond` at expiry boundary, verification at future `--at`, late-signed response, decision before creation, expired-but-authentic status |
| Tampered question / action / digest / context | `oracle.rs::tampered_question_is_rejected`, `tampered_action_digest_and_action_are_rejected`, `tampered_context_is_rejected`; CLI tamper test | changed question; changed action; changed digest; recomputed digest without service key; re-sign with attacker key; response action digest tamper |
| Tampered response | `oracle.rs::tampered_response_fields_are_rejected`; MCP tamper flow | decision flip, operator name/reason/time, rebound request id, request digest, operator key swap, truncated signature |
| Status state machine | `oracle.rs::status_reports_pending_expired_decided_and_invalid` | pending, expired pending, decided approved, decided denied, expired authentic decision, invalid after tamper; `final`/`approved` |
| Storage, keys, and input validation | `oracle.rs::init_is_idempotent_and_never_overwrites_keys`, `request_ids_cannot_escape_the_requests_directory`, `respond_refuses_overwrite_and_invalid_requests`, `respond_refuses_when_operator_pin_file_mismatches_private_key`, `request_and_operator_validation_rejects_bad_input`, `large_deeply_nested_action_round_trips_through_compact_storage` | non-overwrite, idempotent init, mismatch detection, no response overwrite, path traversal, empty fields, TTL bounds, null action, compact storage of deeply nested actions |
| CLI text safety and usage errors | `cli.rs::cli_human_status_escapes_untrusted_question_text`, `cli.rs::cli_rejects_bad_risk_and_missing_arguments` | newline injection into human status output is escaped; invalid risk/decision values; missing responder selector |
| MCP stdio | `mcp.rs` (4 tests) | real child process; `initialize`/`notifications/initialized`/`ping`/`tools/list`/`tools/call`; silent notifications; protocol-version negotiation; legal tool names; exact canonical name and alias; pending → CLI operator respond → decided; get/verify; tamper; expiry; missing/unanswered request; unknown tool/argument; self-approval argument rejection; malformed JSON/-32600/-32601/-32602; clean EOF; uninitialized-home startup refusal |

The MCP tests use only Rust `std` plus the crate's dependencies (no external
scripts or Python). They spawn both the MCP server and the operator CLI as real
child processes, over real pipes.

Limitations of this evidence: no independent security audit, no external
conformance suite, no cross-language test vectors, no fuzzing/property testing
(beyond the listed cases), no hardware-key test, no long-duration or
power-loss test, and no test against a real external MCP client. A passing
suite is not proof of absence of bugs.

---

## 15. What would be needed for real deployment

None of the following exists today:

1. **Trusted time and transparency.** RFC 3161-style timestamps or an external
   append-only/transparency log anchoring receipts so backdating, deletion, and
   rollback are detectable; trusted clock assumptions for `respond`.
2. **Real operator separation.** Operator in a separate OS account/host with
   keys not readable by the agent; hardware-backed keys (TPM/secure enclave/HSM)
   and remote attestation tying the key to a measured operator environment.
3. **Independent operation.** Multiple independent operators, m-of-n policies,
   conflict handling, quorum thresholds tied to risk, and revocation.
4. **Economic and legal accountability.** Stake, slashing, insurance, contractual
   SLAs, clear liability, and professional accountability for approvals.
5. **Liveness and delivery.** A real queue/inbox, notifications, on-call
   routing, escalation and timeout behavior, and an SLA. Today silence is
   simply not approval.
6. **Identity and authorization.** Verified operator identity, roles, and
   authority scoped to the action; policy binding of who may approve what.
7. **Replay and single-use control.** A consumption ledger or nonce service
   (ideally privacy-preserving) so one approval cannot justify repeated actions,
   plus idempotency keys for the action itself.
8. **Key lifecycle and cryptographic agility.** Rotation, revocation,
   multi-device keys, backup/recovery, a plan for verifying historical receipts
   after rotation, and an algorithm-agility path (Ed25519 today; post-quantum
   migration later).
9. **Interoperability.** Full canonicalization specification and cross-language
   vectors (ideally JCS-compatible or a simpler fully specified encoding),
   independent verifiers, standard receipt formats, and mappings to SCITT/AI
   agent receipt work.
10. **Privacy and security engineering.** Encryption at rest/in transit,
    redaction, access control, rate limiting, audit logs, fuzzing, independent
    security review, and incident response.
11. **Operator usability and safety.** A UI that clearly presents the exact
    action, context, risk, and consequences; anti-phishing/anti-prompt-injection
    handling; confirmation and second-person review for high risk; measurable
    operator competence (not just a name/role string).
12. **Claims discipline.** Publish what is actually deployed and tested. Do not
    call this a human-oracle network, a truth oracle, a competence proof, or an
    SLA until those properties are actually built and independently checked.

---

## 16. Code map

| Path | Role |
|---|---|
| [`crates/qat-oracle/Cargo.toml`](../crates/qat-oracle/Cargo.toml) | Crate/binary manifest; dependencies are workspace dependencies |
| [`crates/qat-oracle/src/canonical.rs`](../crates/qat-oracle/src/canonical.rs) | Canonical JSON, SHA-256, domain-separated digest helpers |
| [`crates/qat-oracle/src/model.rs`](../crates/qat-oracle/src/model.rs) | `Risk`, `Decision`, `Request`, `Response`, `Escalation`, `OperatorStatement`, validation, signing preimages, builders |
| [`crates/qat-oracle/src/keys.rs`](../crates/qat-oracle/src/keys.rs) | Ed25519 key generation, parsing, hex signing/verification, key files |
| [`crates/qat-oracle/src/store.rs`](../crates/qat-oracle/src/store.rs) | `OracleHome`, paths, init, atomic non-overwriting writes, loading |
| [`crates/qat-oracle/src/verify.rs`](../crates/qat-oracle/src/verify.rs) | Pins, checks, issues, `VerificationReport`, `verify_receipt`/`verify_request_only` |
| [`crates/qat-oracle/src/ops.rs`](../crates/qat-oracle/src/ops.rs) | High-level create/respond/status/verify operations |
| [`crates/qat-oracle/src/mcp.rs`](../crates/qat-oracle/src/mcp.rs) | MCP stdio JSON-RPC server and tool definitions |
| [`crates/qat-oracle/src/main.rs`](../crates/qat-oracle/src/main.rs) | `qat-oracle` CLI |
| [`crates/qat-oracle/tests/oracle.rs`](../crates/qat-oracle/tests/oracle.rs) | In-process receipt, tamper, expiry, key, status, validation tests |
| [`crates/qat-oracle/tests/cli.rs`](../crates/qat-oracle/tests/cli.rs) | End-to-end CLI, offline verification, archive/at, expiry tests |
| [`crates/qat-oracle/tests/mcp.rs`](../crates/qat-oracle/tests/mcp.rs) | End-to-end MCP stdio tests with a real operator CLI process |

Related QAT documents: [QAT proof spec](QAT_PROOF_SPEC.md) and
[threat model](THREAT_MODEL.md) describe other, separate QAT layers. Oracle is
not a Sijill proof, a ledger, a scanner, or a sandbox; it is a local
human-decision receipt layer. The queue name `bench-os` is a fixed label; it
does not imply an integration with any bench system in this crate.

---

## 17. References

Accessed 2026-12-26 unless noted.

* Model Context Protocol, Tools (2025-11-25), especially **Tool Names** and
  **Error Handling**:
  <https://modelcontextprotocol.io/specification/2025-11-25/server/tools>
  and <https://modelcontextprotocol.io/specification/2025-11-25/server/tools#tool-names>
* Model Context Protocol, Lifecycle (2025-11-25):
  <https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle>
* Model Context Protocol, Transports (2025-11-25):
  <https://modelcontextprotocol.io/specification/2025-11-25/basic/transports>
* SEP-986, Specify Format for Tool Names:
  <https://modelcontextprotocol.io/seps/986-specify-format-for-tool-names>
* RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA):
  <https://www.rfc-editor.org/rfc/rfc8032>
* RFC 8785, JSON Canonicalization Scheme (JCS) — referenced as a standard this
  crate does **not** claim full conformance to:
  <https://www.rfc-editor.org/rfc/rfc8785>
* FIPS 180-4, Secure Hash Standard (SHA-256):
  <https://csrc.nist.gov/pubs/fips/180-4/upd1/final>

---

## 18. Bottom line

QAT Oracle is a usable local primitive for one specific thing: **recording an
agent's request and a local operator's signed, tamper-evident answer with clear
expiry, binding, and offline verification**. It is designed to make the
question “did a specific key holder sign `approved` for this exact action before
the deadline?” answerable.

It is not a human-oracle network, a competence test, a truth oracle, or an
enforcement mechanism. **A signed human decision is not proof of competence.**
