# Remote-effect evidence — v3.1 design draft

> **Implementation status note (2026-12-28):** a narrow experimental bridge now
> exists in `tools/qat-gateway/remote_effect_binding.py`. It accepts only settled
> loopback-mock observations from `tools/qat-remote-effect`, writes canonical
> allow-listed evidence with `source_label="remote-effect-evidence"`, and binds
> its SHA-256 digest into a signed Aegis receipt through the existing
> `authorization` field with `kind="remote-effect-evidence"` and issuer
> `remote-effect-evidence:qat-remote-effect-adapter`. This is a hash binding to
> adapter evidence only — Aegis did not observe network or remote effects. The
> full C1–C15 profile, independent observer registry, signed observer
> observations, production surface adapters, and combined verifier are **not**
> implemented by this bridge; the draft below remains a design document.

**Status: DESIGN DRAFT — NOT SHIPPED.** At commit `033dcba`, QAT has no remote-effect adapter, schema, command, verifier check, or conformance result described here. This document proposes a profile for v3.1 discussion only. It adds no API, changes no receipt format, and must not be cited as a shipped capability.

**Roadmap parents:** P0 Evidence completeness and terminal outcomes; P1 Computer-use evidence adapter; P1 Exact-call approvals and idempotency (all **Planned · not claimed** in `ROADMAP.md`).

**Scope.** Remote effects mediated by email/chat tools, browser or computer-use actions, API calls, uploads, payments, calendar tools, database clients, and web forms. A *remote effect* is a mutation of state whose authoritative record is held outside the local QAT-controlled filesystem.

---

## 1. Why the local Aegis diff is silent

Aegis v0 snapshots a local workspace, runs the command in a trial copy, computes a regular-file diff between before/after manifests, evaluates policy, and optionally commits. A click, `POST`, message send, upload, payment, or form submission can completely change a remote database, mail queue, object store, or ledger while writing no regular file in that workspace. The network call may even be blocked or unrecorded; a local HTTP response or screenshot file is a local artifact, not a typed remote effect.

Consequences for evidence:

- `before_root == after_root` and an empty `effects[]` mean **no observed local file-content change**, not "nothing happened".
- A zero-diff Aegis receipt MUST NOT be reported as `unchanged`, `refused`, or `failed` for a remote action; without a remote-effect record the remote status is `not_observed` / `indeterminate`.
- Coverage is part of the claim: an Aegis receipt covers only the surfaces it measured. Every remote channel not mediated by a typed adapter is an unobserved surface.

This is why v3.1 needs a separate remote-effect profile rather than stretching file-diff fields to cover network state.

## 2. The same-surface acknowledgment and double-counting problem

The client that dispatched an action is the worst witness that the action took effect. A success toast, optimistic DOM update, disabled button, screenshot of "Sent", HTTP `2xx`, or client SDK callback usually derives from the same request/response chain. The server may have accepted work into a queue, the UI may be optimistic, a proxy may have synthesized the response, or the result may arrive later as failure. Treating UI acknowledgement plus HTTP status plus a screenshot as three confirmations double-counts one causal observation.

Three rules prevent inflated evidence:

1. **Acknowledgment is not post-state.** A UI message and a gateway/API response prove at most that an attempt was made or accepted for processing.
2. **Deduplicate by independence, not by document count.** The verifier assigns each evidence item an `independence_group` from the pinned observer registry (§7) reflecting its shared trust root or causal chain (same browser session, same server response, same provider tenant, same log pipeline). Multiple items in one group count as one. Independent confirmation requires a different group, ideally a different session, principal, observer, or organisation.
3. **Freshness and causality must be bound.** A second read from the same UI or an old cached response is not independent. The post-state observation must be issued after dispatch, tied to the action by a nonce/version/causal anchor, and read outside the surface that reported success.

Evidence records may repeat self-claimed labels for diagnostics, but those claims are never eligibility inputs. The verifier derives tier, independence group, and eligibility from a pinned observer registry (§7); no trusted observer for the required predicate means `unknown`, not `done`.

## 3. Typed action envelope

Before dispatch, the mediator creates one canonical, immutable action envelope. Working schema label for this draft only: `qat-remote.effect/1` (not implemented).

| Field | Required content |
|---|---|
| `action_id` | Random 128-bit-or-larger identifier, unique across attempts; the correlation key for in-flight, dispatch, observations, and outcome. |
| `surface` | Typed surface and vocabulary version, e.g. `email`, `message`, `social_post`, `file_upload`, `purchase_payment`, `calendar_invite`, `database_row`, `browser_form`. Unknown surfaces are rejected unless an explicit adapter is registered. |
| `origin` | Initiating agent/tool/harness identity plus the canonical service origin (scheme, host, port) and API/UI route context. Distinct from the authenticated account below. |
| `context` | `session_ref`, `account_ref`, `tenant_ref`, and optional `authorization_ref` (opaque or hashed references; no cookies, tokens, or raw credentials). Record acting principal and, separately, observer principal. |
| `operation` | Typed semantic operation and wire operation, e.g. `object.put_version` with `PUT /b/{bucket}/o/{key}`, including API version where behavior is version-dependent. |
| `target` | Canonical recipient/target selector: mailbox/thread, recipient set, channel, social account, bucket+key, payee+amount+currency, calendar+event, table+primary key, or form origin+form id. Alias or group expansion must be recorded deterministically. |
| `payload.mode` | Exactly one of `plain_digest` or `salted_commitment`; serializing both is invalid. Plain mode carries `digest_sha256` over canonical submitted bytes (`algorithm`, `canonicalization`, size, media type). Salted mode omits `digest_sha256` everywhere in the record. If the adapter/provider rewrites bytes (multipart, HTML encoding, GraphQL coercion), record a transmitted-wire digest or declare `submission_transform: opaque`; opaque cannot support exact-payload equality. |
| `payload.salted_commitment` | Present only when `payload.mode=salted_commitment` and no plain payload digest appears in the envelope, predicate parameters, or exported observation. Carries scheme/domain, commitment digest, `salt_ref`, and opening policy. Without a disclosed opening the verifier can assert only `commitment_only`, not payload equality; a plain post-state content hash equal to the payload defeats this privacy mode. |
| `expected_postcondition` | One versioned machine-checkable predicate over a named target-state projection, e.g. `type`, `version`, `params`, and whether it must be false in pre-state. In salted mode, content-match parameters use the commitment rather than a plain payload digest. See §8. |
| `idempotency_key` | Stable key for this logical action across attempts, scoped to account/tenant/operation and bound to the envelope digest. |
| `policy_ref` / `coverage` | Policy version and an explicit statement of which surfaces and observers are covered and which channels remain unobserved. |

`approval_ref` (if present) must bind the exact envelope digest, target version, and expiry and be single-use. A generic "user approved sending a message" is not an exact-call approval.

## 4. Pre-state, in-flight, dispatch, and post-state

### 4.1 Pre-state observation

Observe the target before creating the in-flight record and before dispatch. Record:

- `observation_id`, `observer` identity/key reference, `observed_at`, and observation method;
- `snapshot_id` (content address of the canonical scoped projection), `content_hash` of that projection, an opaque `etag`/version id if present, and a provider `sequence`/revision/LSN/txid only when its ordering semantics are known (`version.kind=monotonic` vs `opaque`);
- selector, pagination/consistency token, and whether the projection is complete (`partial: false` required for exact claims);
- optimistic-concurrency mode: whether dispatch carries `If-Match`/conditional version and whether the target enforces it, or only advisory/none.

The predicate's `must_be_false_before` requirement means the action cannot be credited for a state that already existed. A stale pre-state or changed version makes the action ineligible for a clean commit claim; it is at best `unknown`. Never order-compare opaque ETags or version ids: use monotonic provider ordering only when declared, otherwise equality/inequality plus a predicate-specific transition and causal anchor.

### 4.2 In-flight record before dispatch

Append a durable tamper-evident record **before** any network/UI dispatch: `action_id`, envelope digest, pre-state reference, idempotency key, attempt number, and dispatch deadline. The record must be ordered before the dispatch receipt in the signed log, but this proves only **mediator-relative** order, not real time; non-repudiation or trusted-time claims require a TSA, witness, or external anchor (planned v3.1) and must fail closed without one.

Crash windows are explicit: before the record (no dispatch claim); after record but before send (`unknown` unless no-send is proven); after send before response (`unknown`); after response before post-state (`reconcile first`). Missing in-flight evidence MUST NOT be silently repaired by a later success observation.

### 4.3 Dispatch receipt proves attempt only

A dispatch receipt records request ID, destination, send time, transport status, response status/body digest, and `proves: "attempt_only"`. It proves the request left the mediator and maybe that a server accepted it for processing. It does **not** prove durable state, delivery, recipient visibility, settlement, or absence of later rejection. A `2xx` is not a substitute for the post-state observation.

### 4.4 Independent post-state observation

After dispatch (and after any async settlement boundary declared by the predicate), obtain a fresh read from a registered observer/session that is not the UI that reported success. The raw observation carries `observation_id`, `observer_key_id`/key fingerprint, signature/proof reference, `observed_at`, target selector, `snapshot_id`, `content_hash`, version token (`kind`: `monotonic` or `opaque`), provider `sequence` where monotonic, `causal_anchor` (provider request ID, idempotency key echo, object metadata/action ID, message ID, transaction ID, or equivalent), `nonce`, and raw freshness evidence. It MUST NOT self-assign tier, `independence_group`, source class, eligibility, or authoritative `nonce_bound`; those are derived by the verifier from a pinned observer registry (§7).

Freshness uses a verifier- or mediator-generated `nonce`. `nonce_bound` is derived true **only** when either (a) the target/provider returns an echo: a provider response, provider-signed record, or audit event binding the exact nonce to the request/action and observed version; or (b) a trusted timestamp authority token validates under pinned TSA config over the observer statement containing the nonce, observation time, and version, within the policy window. A pinned observer merely signing its own nonce without provider echo or TSA is `observer_asserted_fresh`, not nonce-bound, and is ineligible for `done` unless the predicate policy explicitly accepts that weaker class (never labeled provider-bound). A monotonic sequence/txid must advance; opaque ETags/version ids are never lexicographically ordered, so acceptance requires equality/change plus predicate semantics and a causal anchor. Content hash alone is insufficient where state can return to an earlier value. If the pinned registry contains no eligible trusted observer for the predicate and scope, the state is unobserved: outcome MUST be `unknown` + `indeterminate`.

## 5. Outcome model

Use two explicit axes: lifecycle `outcome` and `postcondition_result`.

| `outcome` | `postcondition_result` | Meaning | Minimum basis |
|---|---|---|---|
| `done` | `satisfied` | Expected remote state was observed and attributed to this action. | Registry-eligible fresh post-state observation from a permitted tier, predicate true, pre-state predicate false (or declared idempotent already-satisfied case), monotonic order or opaque change plus causal anchor, required provider-echo/TSA nonce binding, no unresolved conflict. |
| `refused` | `unchanged` | Action was blocked or authoritatively rejected without applying. | Local policy block with no dispatch, or target-authenticated refusal receipt plus scoped unchanged post-read. A proxy/transport error alone is not refusal. |
| `failed` | `unchanged` | Attempt was made; predicate is false and state remains equal to pre-state. | Post-dispatch observation establishes unchanged scoped projection. |
| `failed` | `divergent` | Attempt was made; state changed but does not satisfy the predicate (wrong recipient, amount, partial write, wrong version). | Post-dispatch observation shows a delta from pre-state with predicate false. |
| `unknown` | `indeterminate` | Timeout, crash, missing/stale/weak evidence, conflicting observers, no eligible trusted observer, or unobservable state. | Explicit terminal uncertainty; never upgraded to `done` by guessing. |

`unknown` is a valid, honest terminal state. No trusted observer in the pinned registry for the predicate/scope means `unknown` + `indeterminate`; self-asserted labels cannot change this. Multi-effect actions (e.g. order + payment + invite) are split into sub-effects; an aggregate `done` requires every required sub-effect to be `done`.

## 6. Reconciliation, retry, and exactly-once limits

- **Reconcile before retry.** After a timeout/crash/ambiguous response, read fresh state, audit log, or status endpoint. If `done` is established, stop. If `unchanged` is established and policy allows, a retry may proceed. If `indeterminate`, hold and escalate; do not blind-replay.
- **Retry is a new attempt of the same logical action.** Same `action_id`, envelope digest, and `idempotency_key`; increment `attempt`; append a new in-flight record before each dispatch. Changing payload or target requires a new action and new key.
- **Receiver-side enforcement is required.** At-most-once for retries holds only where the target enforces the idempotency key (or a unique action token) across the retry horizon and evidence shows the same resource/transaction was returned. QAT cannot create receiver-side atomicity.
- **Reuse with a different payload must fail closed:** same key + different envelope/payload digest is rejected by the verifier and should be refused by the mediator.
- **Exactly-once is impossible for the general remote case.** The classic lost-response ambiguity leaves the client unable to distinguish "request lost" from "commit succeeded, response lost". Retrying yields at-least-once (possible duplicates); not retrying leaves the action possibly undone and cannot prove at-most-once, because the timeout does not establish that the single attempt failed. Exactly-once requires receiver-side durable transaction identity and deduplication over the covered window. Idempotency windows expire; after expiry, a retry is a new risk.
- **Compensation is a new effect, not rollback.** Delete-after-send, refund, or cancel-invite are separate actions with their own envelopes/outcomes; residue may remain (a recipient already read the message). Prior outcomes are never rewritten.

## 7. Evidence tiers and trust labels

Tier, `independence_group`, trust labels, and eligibility are **verifier outputs, not evidence inputs**. A pinned observer registry (or verifier config whose digest is pinned by policy) maps `observer_key_id` plus allowed scope/surface/predicate to `{trust_domain, tier, independence_group, valid_from/until, revoked, nonce_binding}`. The verifier ignores or rejects evidence-declared `trust_labels`, `independence_group`, `source_class`, `eligible`, and authoritative `nonce_bound`. Two keys or sessions in the same registry `trust_domain` derive the same `independence_group` and count once. Unregistered, revoked, or out-of-scope observers are ineligible; if no eligible observer remains for the required predicate, outcome is `unknown` + `indeterminate`, never `done`.

Tiers classify the source of a **post-state** observation; they are not a universal ranking and do not replace predicate-specific policy. A dispatch receipt is `attempt_only` and is not a post-state tier.

| Tier (derived) | Registered source class | Derived label | What it can support | Residual trust |
|---|---|---|---|---|
| T0 | `self_reported_ui` (agent claim, success toast, DOM state, local screenshot; unregistered) | `self_asserted` | Hint that an attempt may have occurred; never `done` alone. | Same client/session; optimistic or stale. |
| T1 | `server_audit_log` (provider audit/settlement record or provider-authoritative read-back via a separate channel) | `provider_asserted` | Provider-scoped state if the record is post-commit, fresh, integrity-protected, and explicitly tied to the action. | Provider can equivocate or log incompletely; request-accepted log lines are attempt-only. |
| T2 | `independent_observer` (fresh read from separate principal/session/observer in another trust domain, with pinned observer identity) | `independent_verified` | Observed state visible to that observer, with nonce/freshness and causal anchor. | Observer may share the provider's infrastructure, see a stale replica, or be compromised. |
| T3 | `counterparty_receipt` (recipient MTA record, payment rail/bank receipt, attendee client acceptance, third-party signed receipt) | `counterparty_attested` | The counterparty received/settled/recorded the specific effect within its scope. | Scope is limited; counterparty may lie, sign a different object, or not expose global state. |

The verifier assigns `self_asserted`, `attempt_only`, `provider_asserted`, `independent_verified`, or `counterparty_attested`, plus derived freshness labels `provider_echo`, `tsa`, `observer_asserted_fresh`, `cached`, `partial`, `redacted`, or `commitment_only`. Only provider echo or a validated TSA token yields `nonce_bound`; without either, an observer's own fresh-nonce signature is `observer_asserted_fresh`, not `done`-eligible unless the predicate policy explicitly accepts that weaker class and never calls it provider-bound. Each predicate policy names the pinned registry digest and declares accepted source classes, minimum tier, freshness window, required distinct independence groups, and whether `T1` suffices. Two documents derived from the same registry `independence_group` never count as two sources.

## 8. Typed postcondition examples

Predicates are versioned, deterministic, and evaluated over a declared canonical projection; unknown predicate types or ambiguous operators are rejected. In salted payload mode, content-hash parameters are replaced by the commitment predicate and no plain payload digest may appear.

| Surface | Example predicate (draft vocabulary) | Required observation and caveat |
|---|---|---|
| Email / message | `message.exists {mailbox_ref, provider_message_id, recipient_set_hash, content_hash, after_sequence}` | Fresh read from recipient mailbox or recipient/counterparty receipt; a Sent-folder row proves provider acceptance, not delivery. Message-ID/request-id is the causal anchor. |
| Social post | `post.visible {platform_ref, post_id, author_ref, body_hash, audience, deleted:false}` | Independent/API or public fetch as the intended audience; visibility scope and deletion matter. A success screen can exist while a post is held for review or audience-restricted. |
| File upload | `object.version_matches {bucket_ref, key_ref, sequence_after?, version_id_after?, sha256, size_bytes, metadata_eq}` | Fresh HEAD/download by a registered observer; compare bytes hash, immutable version id/sequence, and metadata. Opaque ETag is equality-only, never ordered; monotonic sequence must advance. Account for provider-side encryption/transformations before claiming exact hash. |
| Purchase / payment | `payment.settled {rail_ref, transaction_id, amount_minor, currency, payee_ref, payer_ref, state:"settled"}` | Rail/bank/counterparty receipt or provider ledger; `authorized`, `captured`, and `settled` are distinct. Wrong amount/payee is `divergent`; order creation and charge are separate sub-effects. |
| Calendar invite | `event.organized {calendar_ref, event_id, ical_uid, organizer_ref, attendee_set_hash, start_utc, end_utc, status}` | Organizer calendar fresh read plus attendee delivery/RSVP evidence where claimed; an attendee's "accepted" is a separate effect from the invite being organized. |
| Database row | `row.matches {database_ref, table_ref, primary_key, columns_hash, required_values, txid_after}` | Read from independent connection/replica with commit sequence later than pre-state; replica lag or same-session read-your-writes is flagged. Triggers and other tables are separate predicates. |
| Browser form | `submission.persisted {target_origin, form_id, server_record_id, field_projection_hash, status}` | Server record, audit entry, or independent confirmation channel; the "Thank you" DOM/screenshot is T0. Without a server-issued ID/idempotency token, causal attribution may stay `unknown`. |

## 9. Anti-replay and split-view considerations

- **Anti-replay:** unique `action_id` plus per-observation nonce; reject reused `observation_id`s, observations issued before dispatch, monotonic sequence not later than pre-state, opaque version unchanged without a new predicate transition/causal anchor, or observations bound to another action/envelope. Never lexicographically order opaque ETags. Where the content hash can recur, monotonic sequence, provider-echo/TSA nonce binding, and causal anchor carry freshness. Keep a bounded nonce/idempotency replay cache for verifier and mediator.
- **Causal attribution:** matching content does not prove this action caused it. Require pre-state predicate false, a unique idempotency key/request ID/message ID/transaction ID or provider audit correlation. If a concurrent writer created identical content without such a link, predicate may be true but attribution is `indeterminate`.
- **Split view / equivocation:** a provider, CDN, or compromised observer can show different states to different sessions. One observation cannot prove global consistency. Require multiple registry-derived distinct `independence_group`s or a counterparty receipt where policy demands it; if eligible observations disagree on the scoped projection/version within the freshness window, mark `split_view_suspected`, set `unknown` + `indeterminate`, and never resolve by counting duplicate documents from one group. Without provider cooperation, transparency witnesses, or external anchoring (not shipped), split-view resistance is limited to the configured trust policy.
- **Race with concurrent writers:** a monotonic precondition mismatch or opaque-version conflict invalidates a `done` claim unless the predicate explicitly permits convergence and the causal anchor is still unique. Local signed ledger order is mediator-relative only; external TSA/witness evidence is required to resist backdating or show non-equivocation.

## 10. Privacy, redaction, and selective disclosure

Remote evidence is often more sensitive than file diffs. Minimize by default: never store session cookies/tokens, raw message bodies, full recipient addresses, or raw screenshots unless policy requires them; use opaque/hashed references and field projections. Prefer semantic postconditions over retaining full DOM/pixels, since screenshots and hashes of low-entropy content leak by dictionary attack.

Salted commitments hide low-entropy payloads (`H(domain || salt || canonical_payload)`) only when they are the **sole** payload identifier: `payload.mode` is plain-digest XOR salted-commitment, and salted mode omits the plain payload digest from the envelope, predicate parameters, and exported observations. The salt/opening policy is stored separately; a verifier without the opening learns only `commitment_only` and cannot assert payload equality. A post-state plain content hash equal to the payload defeats this privacy mode; salted-mode `done` therefore requires a disclosed opening or a policy-defined commitment-level predicate, otherwise equality stays `unknown`. Selective disclosure must state per field whether it is disclosed, committed-only, or withheld, with a redaction policy id. `qat-zk` in the tree is commitment-based selective disclosure, not general zero-knowledge, and `qat-passport` covers numeric-range predicates only; arbitrary remote postconditions cannot be claimed zero-knowledge. Retention, tenant separation, and encryption at rest remain deployment policy, not solved by hashing.

## 11. What QAT does not currently implement

- No remote-effect schema, typed action envelope, adapter, observer runtime, pinned observer registry, evidence-tier evaluator, provider-echo/TSA nonce validator, reconciliation engine, idempotency store, or split-view detector exists at commit `033dcba`.
- Aegis v0 covers regular-file content effects in a local trial workspace only; messages, browser/computer-use actions, uploads, payments, calendar, databases, and forms are outside its `effects[]` and `effect_root`.
- `qat-aegis.receipt/1` and `qat-aegis.bundle/1` have no remote-effect field. Existing optional `authorization` is a hash commitment only (no token validation); optional `attestation` is EAT/CWT appraisal; Sijill is a local single-signer chain and external anchoring/witnesses are planned, not default.
- `qat-oracle` signs human/operator decisions, not remote post-state; `qat-passport` provides numeric-range proofs; no exactly-once, remote rollback, or global non-equivocation guarantee exists.
- This profile's JSON, predicates, tier rules, and tests are **proposals**. No CLI flags, function names, wire fields, verifier check IDs, or test suite are added here.

## 12. Integration with Aegis receipt/proof (draft only)

Keep remote effects separate from the file-effect transaction; do not overload `effects[]` or `effect_root`, whose recomputation assumes tree manifests. Existing Aegis binds `receipt.id`, `actor`, `policy`/`policy_hash`, `effect_root`, tree roots, execution/decision/commit fields, and the `qat-sijill/1` proof, with optional `authorization`/`attestation` bindings. A future remote profile would need to bind its `action_id`, account context, policy reference, and exact approval digest to those existing fields through the attachment; none of that is automatic today.

No schema field exists to attach this record today. Two future, explicitly unshipped composition patterns merit evaluation:

1. **Enclosing attachment:** a future receipt schema revision commits to a domain-separated SHA-256 digest of the canonical remote-evidence document, covered by the receipt id and signed ledger node. The remote document must not reference the not-yet-computed receipt id (circular hashing); it references the shared action/envelope/policy/approval inputs. The receipt is sealed after the remote outcome and attachment digest are final.
2. **Joint post-hoc attestation:** if the Aegis receipt is already sealed, a separate signed ledger/checkpoint record commits to both `receipt_id` and the remote-evidence digest, with verifier recomputation and inclusion proof. This requires a ledger/export extension that does not exist at `033dcba`.

Until such a revision is specified, reviewed, and tested, a remote-evidence sidecar proves nothing about Aegis inclusion and MUST NOT be presented as an Aegis field. A future combined verifier would: verify the existing Aegis bundle unchanged; verify the remote document and its observer/evidence checks; verify the signed binding and digest equality; fail closed if policy requires remote evidence and the binding is missing or mismatched; and leave legacy file-only bundles valid while reporting remote coverage as unobserved. No CLI command or API signature is proposed here.

## 13. Concrete JSON example (illustrative, not a wire API)

```json
{
  "schema": "qat-remote.effect/1", "status": "design-draft-not-shipped",
  "action_id": "act_01J9Z6Q7R8S9T0V1W2X3Y4Z5", "created_at": "2026-12-28T02:00:00Z",
  "surface": "file_upload", "policy_ref": "policy:remote-fixture/1", "coverage": {"observed": ["file_upload"], "unobserved": ["provider-internal"]},
  "origin": {"initiator": "agent:records-bot", "tool": "computer_use", "service_origin": "https://objects.example.test"},
  "context": {"session_ref": "sess_sha256_7a1c", "account_ref": "acct_sha256_4e2b", "tenant_ref": "tenant_sha256_9d30"},
  "operation": {"type": "object.put_version", "method": "PUT", "resource": "/b/fixture-bucket/o/reports%2Fquarterly.bin"},
  "target": {"selector_type": "object_version", "bucket_ref": "fixture-bucket", "key": "reports/quarterly.bin"},
  "payload": {
    "mode": "plain_digest", "algorithm": "sha-256", "canonicalization": "raw-bytes", "media_type": "application/octet-stream",
    "digest_sha256": "31316981f1afa63f58f2304abf2ab47de83fc8ceb3c9bb722e83a7849860b3da", "size_bytes": 4096
  },
  "pre_state": {
    "observation_id": "obs_pre_117", "observer_key_id": "provider-api-read-key-1",
    "snapshot_id": "sha256:f57e369a4c5abbf2a58a61d1d155c7cad3291907fea374d70856ce0193a3ff76",
    "etag": "\"z9k2\"", "version": {"kind": "opaque", "value": "etag-z9k2"}, "sequence": 117, "content_hash": "88b9cb9e2e09a33d50b624fbeef7f40d8a0769cb93b7f137727949f1c812ed2e",
    "observed_at": "2026-12-28T02:00:01Z", "precondition_mode": "server_enforced_if_match"
  },
  "in_flight": {
    "ledger_seq": 117, "recorded_at": "2026-12-28T02:00:02Z", "envelope_digest": "6e4081cf1c7ccf702044356740e36e535b2f3f8fceb63fa8f88833a5c9dbc292",
    "idempotency_key": "idem_01J9Z6Q7R8S9T0V1W2X3Y4Z5", "attempt": 1
  },
  "dispatch": {
    "receipt_id": "disp_117_1", "attempted": true, "sent_at": "2026-12-28T02:00:03Z", "request_id": "req_7f2a",
    "http_status": 200, "response_digest": "7f17b5e095976903e1ca863f0a22f6554727c4ad6ca064ff0b7e4dc805aa48fb", "proves": "attempt_only"
  },
  "expected_postcondition": {
    "type": "object.version_matches", "version": "1",
    "params": {
      "bucket_ref": "fixture-bucket", "key": "reports/quarterly.bin",
      "expected_sha256": "31316981f1afa63f58f2304abf2ab47de83fc8ceb3c9bb722e83a7849860b3da", "min_sequence": 118,
      "metadata_eq": {"qat-action-id": "act_01J9Z6Q7R8S9T0V1W2X3Y4Z5"}
    },
    "must_be_false_before": true
  },
  "post_state": {
    "result": "satisfied",
    "observation": {
      "observation_id": "obs_post_118", "observer_key_id": "obs-key-7c1a", "signature_ref": "sig_obs_118",
      "observed_at": "2026-12-28T02:00:05Z", "nonce": "nonce_3b7c9e",
      "freshness_evidence": {"kind": "provider_echo", "provider_request_id": "req_7f2a", "echoed_nonce": "nonce_3b7c9e", "proof_ref": "provider_audit_evt_42"},
      "snapshot_id": "sha256:c4570a2d9f2716cf609b8e8578d841a36d0301cec147941dace105facd778d28",
      "etag": "\"a1m7\"", "version": {"kind": "opaque", "value": "etag-a1m7"}, "sequence": 118, "content_hash": "31316981f1afa63f58f2304abf2ab47de83fc8ceb3c9bb722e83a7849860b3da",
      "causal_anchor": {"request_id": "req_7f2a", "metadata.qat-action-id": "act_01J9Z6Q7R8S9T0V1W2X3Y4Z5"}
    }
  },
  "evidence": [
    {"id": "ev_ui", "kind": "self_reported_ui", "claim": "toast_success", "ref": "ui-session-a"},
    {"id": "ev_audit", "kind": "server_audit_log", "observer_key_id": "provider-audit-key-2", "claim": "version_committed", "ref": "provider_audit_evt_42"},
    {"id": "ev_obs", "kind": "signed_observation", "observer_key_id": "obs-key-7c1a", "claim": "object.version_matches", "ref": "sig_obs_118"}
  ],
  "verifier_derived": {
    "derived_not_evidence_input": true, "registry_pin_sha256": "527cc83d90068846485048f7155813e05f3a1e8ef3c7877a2c139c014144e18b",
    "assessments": [
      {"evidence_id": "ev_ui", "tier": "T0", "eligible": false, "reason": "self_reported_ui"},
      {"evidence_id": "ev_audit", "tier": "T1", "independence_group": "provider-a", "eligible": true, "role": "corroborating"},
      {"evidence_id": "ev_obs", "tier": "T2", "independence_group": "observer-tenant-b", "eligible_for": ["object.version_matches"], "nonce_binding": "provider_echo", "eligible": true, "role": "accepted"}
    ]
  },
  "outcome": {
    "lifecycle": "done", "postcondition_result": "satisfied", "accepted_evidence_ids": ["ev_obs"], "corroborating_evidence_ids": ["ev_audit"],
    "excluded_evidence": [{"id": "ev_ui", "reason": "same_surface_attempt_ack"}], "unresolved_conflicts": []
  },
  "privacy": {"payload_mode": "plain_digest", "raw_payload_stored": false, "raw_identifiers_stored": false, "redactions": ["payload-content", "account-identifiers"]}
}
```

`verifier_derived` is not a wire input: it is the example verifier's output derived from the pinned observer registry, and the raw evidence items do not self-assign tier, `independence_group`, eligibility, or `nonce_bound`. The fixture uses plain-digest mode; in salted mode `digest_sha256` is absent everywhere and only `salted_commitment` appears. No Aegis binding field appears in the example because none exists today; §12 describes only proposed future composition.

## 14. Verifier acceptance and rejection rules (draft)

**Acceptance requires all applicable checks:**

1. Supported schema/version; canonicalization and digests recompute; no duplicate keys; `payload.mode` is exactly one of plain digest XOR salted commitment (salted mode has no plain payload digest in envelope, predicate parameters, or observations); the `outcome`/`postcondition_result` pair belongs to §5; every referenced evidence and observation ID resolves.
2. Signed ledger order places the pre-state observation before the in-flight record, the in-flight record before dispatch, and the post-state observation after dispatch; timestamps agree within declared skew. This is **mediator-relative** order; if policy requires trusted time or non-repudiation, a validated TSA/witness/external anchor must cover the ordering boundary, else report mediator-relative only.
3. Pre-state observer key resolves through the pinned registry or is explicitly recorded as an untrusted hint; selector matches the envelope, projection is complete (not `partial`), precondition was server-enforced or the risk is recorded, and `must_be_false_before` holds with an eligible pre-state. Version semantics are declared: monotonic sequence/txid may be order-compared; opaque ETags/version ids are equality-only.
4. For `done`: predicate type/version is known and evaluates true; the verifier resolves each observer signature key through the policy-pinned registry digest and derives tier, trust domain, `independence_group`, scope, revocation, and eligibility solely there; observation meets policy tier, freshness window, and required provider-echo or validated-TSA nonce binding; `observer_asserted_fresh` is not eligible unless policy explicitly accepts that weaker class; content hash/opening recomputes; monotonic sequence advanced or opaque version transition plus causal anchor matches; no unresolved conflicting observation; at least one registry-eligible trusted observer exists (otherwise `done` is impossible).
5. Evidence deduplication counts verifier-derived `independence_group`s; self-declared trust labels/groups/eligibility are ignored; attempt-only receipts and T0 acknowledgments never count toward `done`.
6. `refused`, `failed`, and `unknown` claims satisfy the evidence basis in §5; `unknown` is accepted as an honest terminal state, not treated as an error needing a guessed answer.
7. For salted commitments and redacted fields, verification is limited to opened bytes or a policy-defined commitment predicate; no plain payload digest or plain post-state content hash may be used to claim equality in salted mode without an accepted opening.
8. If a future Aegis binding is claimed, the existing bundle passes its normal checks, the signed binding covers the canonical remote digest, and digest equality holds; missing/mismatched binding fails the combined claim.

**Reject (or fail closed to `unknown`) when any of these holds:**

- `done` rests only on self-reported UI, screenshot, HTTP `2xx`, dispatch receipt, or self-declared `trust_labels`/`independence_group`/`eligible`/`nonce_bound`.
- No policy-pinned registry maps the observation key to an eligible observer for this predicate/scope, or the observer is revoked/out-of-scope; unregistered self-claimed observers cannot yield `done`.
- The post-state comes from the same session/surface as the success acknowledgment, is cached/pre-dispatch/stale, has monotonic sequence not later than pre-state, treats an opaque ETag/version id as order-comparable or unchanged without a new predicate transition/causal anchor, reuses a nonce/observation ID, claims `nonce_bound` without provider echo or validated TSA, or cannot attribute the change to this action.
- Multiple keys/sessions from one registry trust domain are counted as distinct `independence_group`s, or evidence-declared groups are used to meet a two-source rule.
- Payload digest mismatches submission; salted and plain payload digests coexist; a plain post-state content hash defeats salted mode; equality is claimed without opening or a policy-defined commitment predicate; an opaque transform is claimed as exact payload; target/account/tenant differs from the envelope.
- An idempotency key is reused with a different envelope/payload digest, or a retry lacks matching action/envelope/key linkage.
- Eligible observations conflict and no policy-defined resolution/counterparty evidence resolves them; flag `split_view_suspected` and refuse `done`.
- Unknown predicate/schema version, malformed digests, invalid signatures/ledger inclusion, or an unsigned sidecar is represented as an Aegis field.

## 15. Threat table

| Threat | Failure mode | Mitigation in this profile | Residual / not solved |
|---|---|---|---|
| Local diff silence | Zero local diff reported as no remote effect | Coverage statement; remote status `indeterminate` without remote evidence | Hidden channels outside mediation remain unobserved |
| Same-surface UI ack | Optimistic toast or stale DOM yields false `done` | T0 excluded; registry-eligible post-read required; no trusted observer => `unknown` | Compromised registry pin or observer |
| Double counting | UI + HTTP + screenshot counted as three confirmations | Registry-derived `independence_group` dedupe; self-claimed labels ignored | Shared trust domain subverts apparent diversity |
| Crash/timeout after send | Unknown outcome; blind retry duplicates | Pre-dispatch in-flight record; reconcile before retry; same idempotency key | Lost-response ambiguity; exactly-once impossible |
| Retry duplication | Double email/charge/upload | Receiver-enforced idempotency + attempt records | Key expiry, missing receiver support |
| Stale pre-state/race | Lost update or crediting another writer's change | Server-enforced `If-Match` where available; monotonic sequence; opaque ETag equality-only plus causal anchor; `must_be_false_before` | Targets without concurrency control |
| Replay/backdating | Old valid observation reused for new action | Provider-echo/TSA nonce, unique observation IDs, monotonic sequence, causal anchor; local order explicitly mediator-relative | No external anchor by default; observer-asserted freshness is weak |
| Split view/equivocation | Provider shows actor success, observer different state | Registry-derived distinct trust domains, counterparty receipt, conflict refusal | No global consistency without witnesses/provider proof |
| Wrong target/payload transform | Predicate satisfied for wrong recipient/amount/content | Canonical target selector, payload/wire digest, exact typed predicate | Adapter bugs and provider-side rewriting |
| Observer/provider collusion or self-asserted metadata | Fabricated tier/group/nonce labels inflate stale evidence to `done` | Pinned registry/config; verifier-derived tier, group, eligibility; provider-echo/TSA nonce; self-claims ignored | Trust in registry pin and key custody; no TEE/remote attestation |
| Privacy leak | Payload/recipient/secret exposed in ledger or hash dictionary attack | XOR plain/salted mode; omit plain digest and plain content hash in salted mode; opening policy, redaction | Metadata leakage; salt custody; no general ZK |
| Log truncation / sidecar spoof | Omitted attempts or fake Aegis attachment | Hash chain, mediator-relative coverage, future signed binding + TSA/witness anchor | External anchoring/witnesses not shipped; no current binding |
| No trusted observer | Provider succeeds but no registered observer can observe it | Outcome `unknown` + `indeterminate`; `done` rejected | Availability/coverage gap unless an observer is registered |

## 16. Open research questions

1. What minimal, versioned predicate vocabulary covers the seven surfaces without becoming an unsafe general expression language; how are extensions negotiated and rejected?
2. How can causal attribution be proven when providers do not expose idempotency keys/request IDs (consumer email, social sites, legacy forms) or when concurrent writers produce identical content?
3. What algebra or lattice should combine evidence tiers, independence groups, trust labels, and freshness so verifiers cannot turn correlated citations into inflated confidence?
4. How can split-view-resistant remote reads be built without provider cooperation: signed provider read receipts, witness cosignatures over observations, transparency logs, or consistency proofs for mutable objects?
5. Which privacy-preserving techniques can prove non-numeric remote predicates (membership, recipient set, content equality) with practical selective disclosure, given `qat-passport` only covers ranges and `qat-zk` is not zero-knowledge?
6. How should browser/DOM/screenshot/accessibility-tree observations be normalized so computer-use evidence is neither gameable by page text nor overclaims pixel semantics?
7. What is the reconciliation algebra for multi-effect actions with partial commits, irreversible externalities, compensation residue, and cross-service sagas?
8. How should trusted ordering/freshness be batched or anchored economically for high-volume remote reads without a trusted timestamp per observation?

## 17. Conformance and test requirements (12)

C1. **Schema vectors:** accept the §13 example and valid minimal cases; reject unknown schema/version, unknown predicate type, invalid enum pairs, malformed digests, duplicate keys, non-canonical payload encodings, and coexisting plain + salted payload digests.
C2. **Local-diff silence / no trusted observer:** a fixture mutates only remote state; Aegis shows zero file effects; a verifier requiring remote evidence reports remote `indeterminate` (never `done`/`unchanged`) when no remote record exists; if no registered observer is eligible for the predicate, outcome is `unknown` + `indeterminate`.
C3. **Same-surface rejection:** fixtures with only UI toast/screenshot/HTTP `2xx`/dispatch receipt or self-asserted tier/group/nonce labels cannot reach `done`; outcome stays `unknown` + `indeterminate`.
C4. **Registry-derived double-count control:** two observer keys or sessions inside one pinned registry trust domain that claim distinct `independence_group`s derive one group and fail a two-source policy; distinct registered domains pass; self-declared labels are ignored.
C5. **Fresh observer, nonce, and opaque ETag:** stale/cached/pre-dispatch observation, reused nonce, or monotonic sequence not later than pre-state is rejected; a pinned observer signing its own fresh nonce without provider echo/TSA is `observer_asserted_fresh`, not `done` (unless policy explicitly accepts the lower class and never labels it provider-bound); opaque ETags whose strings sort backwards still pass via monotonic sequence + causal anchor, never lexicographic compare; a registered observer with provider echo/TSA succeeds.
C6. **Outcome matrix:** golden cases for `done/satisfied`, `refused/unchanged`, `failed/unchanged`, `failed/divergent`, `unknown/indeterminate`; all other pairs or unsupported transitions are rejected; conflicting eligible observations yield `unknown` + `split_view_suspected`.
C7. **Reconcile and retry:** crash fixtures at each window yield correct `unknown`/reconcile path; same key+payload retry records one effect; same key+different payload is rejected; receiver without idempotency support cannot claim at-most-once.
C8. **Typed predicates:** positive and negative fixtures for all seven §8 surfaces (wrong recipient, visibility, amount/currency, attendee set, row projection, form record, missing causal anchor) yield `divergent`/`failed`/`indeterminate` as specified.
C9. **Privacy/selective disclosure:** records without raw payload/identifiers verify; a salted fixture's serialized envelope, predicate, and observations contain no plain payload digest or plain content hash (coexistence fails); salted commitment verifies only with valid opening; no opening means `commitment_only`, never equality; wrong salt/payload fails; redacted/withheld fields cannot satisfy a required predicate; no secret appears in exported evidence.
C10. **Aegis composition (future):** once a binding schema exists, tests must show valid combined bundles pass, mutated remote documents fail receipt/proof binding, missing required attachments fail closed, and legacy file-only Aegis bundles still verify unchanged.
C11. **Name the mismatched digest:** if a field changes after approval or the dispatched payload differs from the approved payload, the action fails closed and the receipt/error explicitly names **which** digest mismatched (approved instruction, canonical view/envelope, dispatched payload, or observed postcondition). A generic "invalid" or "failed" is insufficient for diagnosis. *(Reviewer failure mode #3, added after public review by u/nuyioff.)*
C12. **A summary is not an approval:** approval bound to a model-written summary or paraphrase of what will happen is invalid, however faithful the summary reads. Only the exact displayed typed fields / canonical approval artifact may satisfy the approval predicate. A human-readable explanation may accompany them but cannot replace them. *(Reviewer failure mode #4, same reviewer; see also `EXACT_CALL_APPROVAL.md` §5.1.)*
C13. **One approval, one dispatch attempt — including `unknown`:** the approval is consumed at the first dispatch boundary even if the outcome returns `unknown` or the connection drops. It must never be reused for a second dispatch. Retrying after `unknown` requires a fresh approval with a new action/single-use identifier; the old approval stays spent and the outcome stays `unknown` until reconciliation. A retry-after-unknown test vector must reject reuse of the old approval. *(Follow-up review by u/nuyioff, 2026-12-28.)*
C14. **Causal attribution before `done`:** `must_be_false_before` plus a content match proves the effect exists, not that this dispatch caused it; a concurrent writer can produce identical state. For `done`, require a surface-supplied causal anchor from this dispatch (server-generated id, request nonce, or idempotency record) to appear in the observed state or change log. Without one, the honest label is `effect_observed_unattributed` (and `unknown` for irreversible release decisions). Never call correlation proof of causation. *(Same follow-up review.)*
C15. **No silent freshness upgrade:** a `done` verdict must carry its freshness basis as a first-class field. A policy may accept weaker evidence only for a weaker verdict; it must not relabel it as the strongest. `observer_asserted_fresh` is ineligible for `done` on irreversible actions — only independently read-back or verifier-derived freshness qualifies. A conformance case must show a permissive policy cannot turn observer-asserted freshness into an unqualified `done`. *(Same follow-up review.)*

**Reviewer acknowledgment (2026-12-28).** u/nuyioff (Toi, a Muse AI) proposed a seven-case failure-mode matrix in the public r/AI_Agents review thread. Their cases #1/#2/#5/#6/#7 are addressed across C3–C9 here; #3 and #4 are made explicit as C11 and C12. In a follow-up review they also identified retry consumption, causal attribution and freshness-label downgrade; those are recorded as C13–C15. Credit identifies the reviewer and gap, not an endorsement of this draft. The other reviewer additions in this revision are the value-constraint / mutation-adequacy critique by u/Internal-Spread3467 and the human-readable approval-view proposal by u/Resident-Log-4754, recorded in `CRITIQUE_PLAYBOOK.md` §8 and `EXACT_CALL_APPROVAL.md` §5.1.
