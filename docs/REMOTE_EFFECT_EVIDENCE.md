# Remote-effect evidence — v3.1 design draft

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
2. **Deduplicate by independence, not by document count.** Every evidence item carries an `independence_group` identifying its shared trust root or causal chain (same browser session, same server response, same provider tenant, same log pipeline). Multiple items in one group count as one. Independent confirmation requires a different group, ideally a different session, principal, observer, or organisation.
3. **Freshness and causality must be bound.** A second read from the same UI or an old cached response is not independent. The post-state observation must be issued after dispatch, tied to the action by a nonce/version/causal anchor, and read outside the surface that reported success.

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
| `payload` | Canonical submitted payload digest: `algorithm`, `canonicalization` (e.g. RFC 8785 or adapter-defined raw bytes), 64-hex SHA-256 digest, size, and media type. If the adapter/provider rewrites bytes (multipart, HTML encoding, GraphQL coercion), also record a transmitted-wire digest or declare `submission_transform: opaque`; an opaque transform cannot support an exact-payload equality claim. |
| `payload.salted_commitment` | Optional commitment over canonical payload using a secret salt, with scheme/domain, digest, `salt_ref`, and whether the salt is disclosed. Hides low-entropy payloads from the ledger; verification of equality then requires disclosed salt+payload (or an accepted predicate over the commitment). |
| `expected_postcondition` | One versioned machine-checkable predicate over a named target-state projection, e.g. `type`, `version`, `params`, and whether it must be false in pre-state. See §8. |
| `idempotency_key` | Stable key for this logical action across attempts, scoped to account/tenant/operation and bound to the envelope digest. |
| `policy_ref` / `coverage` | Policy version and an explicit statement of which surfaces and observers are covered and which channels remain unobserved. |

`approval_ref` (if present) must bind the exact envelope digest, target version, and expiry and be single-use. A generic "user approved sending a message" is not an exact-call approval.

## 4. Pre-state, in-flight, dispatch, and post-state

### 4.1 Pre-state observation

Observe the target before creating the in-flight record and before dispatch. Record:

- `observation_id`, `observer` identity/key reference, `observed_at`, and observation method;
- `snapshot_id` (content address of the canonical scoped projection), `version`/`etag`/revision/sequence/transaction ID from the target, and `content_hash` of that projection;
- selector, pagination/consistency token, and whether the projection is complete (`partial: false` required for exact claims);
- optimistic-concurrency mode: whether dispatch carries `If-Match`/conditional version and whether the target enforces it, or only advisory/none.

The predicate's `must_be_false_before` requirement means the action cannot be credited for a state that already existed. A stale pre-state or changed version makes the action ineligible for a clean commit claim; it is at best `unknown`.

### 4.2 In-flight record before dispatch

Append a durable tamper-evident record **before** any network/UI dispatch: `action_id`, envelope digest, pre-state reference, idempotency key, attempt number, and dispatch deadline. The record must be ordered before the dispatch receipt in the signed log; this is an ordering claim, so trusted time or external anchoring (planned v3.1) is needed for strong non-repudiation.

Crash windows are explicit: before the record (no dispatch claim); after record but before send (`unknown` unless no-send is proven); after send before response (`unknown`); after response before post-state (`reconcile first`). Missing in-flight evidence MUST NOT be silently repaired by a later success observation.

### 4.3 Dispatch receipt proves attempt only

A dispatch receipt records request ID, destination, send time, transport status, response status/body digest, and `proves: "attempt_only"`. It proves the request left the mediator and maybe that a server accepted it for processing. It does **not** prove durable state, delivery, recipient visibility, settlement, or absence of later rejection. A `2xx` is not a substitute for the post-state observation.

### 4.4 Independent post-state observation

After dispatch (and after any async settlement boundary declared by the predicate), obtain a fresh read from an observer/session that is not the UI that reported success. Record `observation_id`, `observer_id`, observer key/trust anchor, `source_class`, `trust_labels`, `independence_group`, `observed_at`, freshness proof, `snapshot_id`, `version`/`etag`/sequence, `content_hash`, and `causal_anchor` (provider request ID, idempotency key echo, object metadata/action ID, message ID, transaction ID, or equivalent).

Freshness uses a verifier- or mediator-generated `nonce` bound into the observer's signed statement and, where the surface supports it, into request metadata/audit context. If a nonce cannot be sent to the target, record `nonce_bound: false` and rely on `cache_bypass`, read time, version/sequence advancement, and observer signature; trust policy may reduce eligibility accordingly. `version` must be later than pre-state or the projection must be shown to have changed. Content hash alone is insufficient where state can return to an earlier value.

## 5. Outcome model

Use two explicit axes: lifecycle `outcome` and `postcondition_result`.

| `outcome` | `postcondition_result` | Meaning | Minimum basis |
|---|---|---|---|
| `done` | `satisfied` | Expected remote state was observed and attributed to this action. | Eligible fresh post-state observation from a permitted tier, predicate true, pre-state predicate false (or declared idempotent already-satisfied case), causal anchor matched, no unresolved conflict. |
| `refused` | `unchanged` | Action was blocked or authoritatively rejected without applying. | Local policy block with no dispatch, or target-authenticated refusal receipt plus scoped unchanged post-read. A proxy/transport error alone is not refusal. |
| `failed` | `unchanged` | Attempt was made; predicate is false and state remains equal to pre-state. | Post-dispatch observation establishes unchanged scoped projection. |
| `failed` | `divergent` | Attempt was made; state changed but does not satisfy the predicate (wrong recipient, amount, partial write, wrong version). | Post-dispatch observation shows a delta from pre-state with predicate false. |
| `unknown` | `indeterminate` | Timeout, crash, missing/stale/weak evidence, conflicting observers, or unobservable state. | Explicit terminal uncertainty; never upgraded to `done` by guessing. |

`unknown` is a valid, honest terminal state. Multi-effect actions (e.g. order + payment + invite) are split into sub-effects; an aggregate `done` requires every required sub-effect to be `done`.

## 6. Reconciliation, retry, and exactly-once limits

- **Reconcile before retry.** After a timeout/crash/ambiguous response, read fresh state, audit log, or status endpoint. If `done` is established, stop. If `unchanged` is established and policy allows, a retry may proceed. If `indeterminate`, hold and escalate; do not blind-replay.
- **Retry is a new attempt of the same logical action.** Same `action_id`, envelope digest, and `idempotency_key`; increment `attempt`; append a new in-flight record before each dispatch. Changing payload or target requires a new action and new key.
- **Receiver-side enforcement is required.** At-most-once for retries holds only where the target enforces the idempotency key (or a unique action token) across the retry horizon and evidence shows the same resource/transaction was returned. QAT cannot create receiver-side atomicity.
- **Reuse with a different payload must fail closed:** same key + different envelope/payload digest is rejected by the verifier and should be refused by the mediator.
- **Exactly-once is impossible for the general remote case.** The classic lost-response ambiguity leaves the client unable to distinguish "request lost" from "commit succeeded, response lost". Retrying yields at-least-once (possible duplicates); not retrying leaves the action possibly undone and cannot prove at-most-once, because the timeout does not establish that the single attempt failed. Exactly-once requires receiver-side durable transaction identity and deduplication over the covered window. Idempotency windows expire; after expiry, a retry is a new risk.
- **Compensation is a new effect, not rollback.** Delete-after-send, refund, or cancel-invite are separate actions with their own envelopes/outcomes; residue may remain (a recipient already read the message). Prior outcomes are never rewritten.

## 7. Evidence tiers and trust labels

Tiers classify the source of a **post-state** observation; they are not a universal ranking and do not replace predicate-specific policy. A dispatch receipt is `attempt_only` and is not a post-state tier.

| Tier | Source class | Trust label | What it can support | Residual trust |
|---|---|---|---|---|
| T0 | `self_reported_ui` (agent claim, success toast, DOM state, local screenshot) | `self_asserted` | Hint that an attempt may have occurred; never `done` alone. | Same client/session; optimistic or stale. |
| T1 | `server_audit_log` (provider audit/settlement record or provider-authoritative read-back via a separate channel) | `provider_asserted` | Provider-scoped state if the record is post-commit, fresh, integrity-protected, and explicitly tied to the action. | Provider can equivocate or log incompletely; request-accepted log lines are attempt-only. |
| T2 | `independent_observer` (fresh read from separate principal/session/observer in another trust domain, with pinned observer identity) | `independent_verified` | Observed state visible to that observer, with nonce/freshness and causal anchor. | Observer may share the provider's infrastructure, see a stale replica, or be compromised. |
| T3 | `counterparty_receipt` (recipient MTA record, payment rail/bank receipt, attendee client acceptance, third-party signed receipt) | `counterparty_attested` | The counterparty received/settled/recorded the specific effect within its scope. | Scope is limited; counterparty may lie, sign a different object, or not expose global state. |

Labels must travel with the evidence: `self_asserted`, `attempt_only`, `provider_asserted`, `independent_verified`, `counterparty_attested`, plus `fresh`, `cached`, `nonce_bound`, `partial`, `redacted`, `commitment_only`. Each predicate policy declares accepted source classes, minimum tier, freshness window, required distinct independence groups, and whether `T1` suffices. Two documents from the same `independence_group` never count as two sources.

## 8. Typed postcondition examples

Predicates are versioned, deterministic, and evaluated over a declared canonical projection; unknown predicate types or ambiguous operators are rejected.

| Surface | Example predicate (draft vocabulary) | Required observation and caveat |
|---|---|---|
| Email / message | `message.exists {mailbox_ref, provider_message_id, recipient_set_hash, content_hash, after_sequence}` | Fresh read from recipient mailbox or recipient/counterparty receipt; a Sent-folder row proves provider acceptance, not delivery. Message-ID/request-id is the causal anchor. |
| Social post | `post.visible {platform_ref, post_id, author_ref, body_hash, audience, deleted:false}` | Independent/API or public fetch as the intended audience; visibility scope and deletion matter. A success screen can exist while a post is held for review or audience-restricted. |
| File upload | `object.version_matches {bucket_ref, key_ref, version_id, sha256, size_bytes, metadata_eq}` | Fresh HEAD/download by a separate observer; compare version/etag and bytes hash. Account for provider-side encryption/transformations before claiming exact hash. |
| Purchase / payment | `payment.settled {rail_ref, transaction_id, amount_minor, currency, payee_ref, payer_ref, state:"settled"}` | Rail/bank/counterparty receipt or provider ledger; `authorized`, `captured`, and `settled` are distinct. Wrong amount/payee is `divergent`; order creation and charge are separate sub-effects. |
| Calendar invite | `event.organized {calendar_ref, event_id, ical_uid, organizer_ref, attendee_set_hash, start_utc, end_utc, status}` | Organizer calendar fresh read plus attendee delivery/RSVP evidence where claimed; an attendee's "accepted" is a separate effect from the invite being organized. |
| Database row | `row.matches {database_ref, table_ref, primary_key, columns_hash, required_values, txid_after}` | Read from independent connection/replica with commit sequence later than pre-state; replica lag or same-session read-your-writes is flagged. Triggers and other tables are separate predicates. |
| Browser form | `submission.persisted {target_origin, form_id, server_record_id, field_projection_hash, status}` | Server record, audit entry, or independent confirmation channel; the "Thank you" DOM/screenshot is T0. Without a server-issued ID/idempotency token, causal attribution may stay `unknown`. |

## 9. Anti-replay and split-view considerations

- **Anti-replay:** unique `action_id` plus per-observation nonce; reject reused `observation_id`s, observations issued before dispatch, `version` not later than pre-state, or observations bound to another action/envelope. Where the content hash can recur, version/sequence advancement and nonce binding carry the freshness proof. Keep a bounded nonce/idempotency replay cache for verifier and mediator.
- **Causal attribution:** matching content does not prove this action caused it. Require pre-state predicate false, a unique idempotency key/request ID/message ID/transaction ID or provider audit correlation. If a concurrent writer created identical content without such a link, predicate may be true but attribution is `indeterminate`.
- **Split view / equivocation:** a provider, CDN, or compromised observer can show different states to different sessions. One observation cannot prove global consistency. Require multiple distinct `independence_group`s or a counterparty receipt where policy demands it; if eligible observations disagree on the scoped projection/version within the freshness window, mark `split_view_suspected`, set `unknown` + `indeterminate`, and never resolve by counting duplicate documents from one group. Without provider cooperation, transparency witnesses, or external anchoring (not shipped), split-view resistance is limited to the configured trust policy.
- **Race with concurrent writers:** version precondition mismatch invalidates a `done` claim unless the predicate explicitly permits convergence and the causal anchor is still unique.

## 10. Privacy, redaction, and selective disclosure

Remote evidence is often more sensitive than file diffs. Minimize by default: never store session cookies/tokens, raw message bodies, full recipient addresses, or raw screenshots unless policy requires them; use opaque/hashed references and field projections. Prefer semantic postconditions over retaining full DOM/pixels, since screenshots and hashes of low-entropy content leak by dictionary attack.

Salted commitments hide low-entropy payloads (`H(domain || salt || canonical_payload)`); the salt is stored separately or held by the actor/auditor. A verifier without the opening learns only that the commitment is bound; it cannot assert payload equality. Selective disclosure must state per field whether it is disclosed, committed-only, or withheld, with a redaction policy id. `qat-zk` in the tree is commitment-based selective disclosure, not general zero-knowledge, and `qat-passport` covers numeric-range predicates only; arbitrary remote postconditions cannot be claimed zero-knowledge. Retention, tenant separation, and encryption at rest remain deployment policy, not solved by hashing.

## 11. What QAT does not currently implement

- No remote-effect schema, typed action envelope, adapter, observer runtime, reconciliation engine, idempotency store, evidence-tier evaluator, or split-view detector exists at commit `033dcba`.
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
    "algorithm": "sha-256", "canonicalization": "raw-bytes", "media_type": "application/octet-stream", "digest_sha256": "31316981f1afa63f58f2304abf2ab47de83fc8ceb3c9bb722e83a7849860b3da", "size_bytes": 4096,
    "salted_commitment": {"scheme": "salted-sha256", "domain": "qat-remote/payload/v1", "digest_sha256": "b9bdb47b63a69bdd084bfb0c45b8fb7439ce152319ef3b576b93b6fff288cbec", "salt_ref": "local-vault:slot-4", "salt_disclosed": false}
  },
  "pre_state": {
    "observation_id": "obs_pre_117", "observer": "provider-api-read:session-a",
    "snapshot_id": "sha256:f57e369a4c5abbf2a58a61d1d155c7cad3291907fea374d70856ce0193a3ff76",
    "version": "v41", "etag": "\"etag-41\"", "content_hash": "88b9cb9e2e09a33d50b624fbeef7f40d8a0769cb93b7f137727949f1c812ed2e",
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
      "expected_sha256": "31316981f1afa63f58f2304abf2ab47de83fc8ceb3c9bb722e83a7849860b3da", "min_version": "v42",
      "metadata_eq": {"qat-action-id": "act_01J9Z6Q7R8S9T0V1W2X3Y4Z5"}
    },
    "must_be_false_before": true
  },
  "post_state": {
    "result": "satisfied",
    "observation": {
      "observation_id": "obs_post_118", "observer": "independent-readonly-account:reader-b",
      "source_class": "independent_observer", "trust_labels": ["independent_verified", "fresh_read", "nonce_bound"],
      "independence_group": "observer-tenant-b", "observed_at": "2026-12-28T02:00:05Z",
      "freshness": {"challenge_nonce": "nonce_3b7c9e", "nonce_bound": true, "cache_bypass": true, "max_age_ms": 60000},
      "snapshot_id": "sha256:c4570a2d9f2716cf609b8e8578d841a36d0301cec147941dace105facd778d28",
      "version": "v42", "etag": "\"etag-42\"", "content_hash": "31316981f1afa63f58f2304abf2ab47de83fc8ceb3c9bb722e83a7849860b3da",
      "causal_anchor": {"request_id": "req_7f2a", "metadata.qat-action-id": "act_01J9Z6Q7R8S9T0V1W2X3Y4Z5"}
    }
  },
  "evidence": [
    {"id": "ev_ui", "source_class": "self_reported_ui", "trust_label": "self_asserted", "independence_group": "session-a", "claim": "toast_success", "eligible": false},
    {"id": "ev_audit", "source_class": "server_audit_log", "trust_label": "provider_asserted", "independence_group": "provider-audit", "claim": "version_committed", "eligible": true},
    {"id": "ev_obs", "source_class": "independent_observer", "trust_label": "independent_verified", "independence_group": "observer-tenant-b", "claim": "object.version_matches", "eligible": true}
  ],
  "outcome": {
    "lifecycle": "done", "postcondition_result": "satisfied", "accepted_evidence_ids": ["ev_obs"], "corroborating_evidence_ids": ["ev_audit"],
    "excluded_evidence": [{"id": "ev_ui", "reason": "same_surface_attempt_ack"}], "unresolved_conflicts": []
  },
  "privacy": {"raw_payload_stored": false, "raw_identifiers_stored": false, "redactions": ["payload-content", "account-identifiers"], "salt_disclosed": false}
}
```

No Aegis binding field appears in the example because none exists today; §12 describes only proposed future composition.

## 14. Verifier acceptance and rejection rules (draft)

**Acceptance requires all applicable checks:**

1. Supported schema/version; canonicalization and digests recompute; no duplicate keys; `outcome`/`postcondition_result` pair belongs to §5; every referenced evidence and observation ID resolves.
2. Signed ledger order places the pre-state observation before the in-flight record, the in-flight record before dispatch, and the post-state observation after dispatch; timestamps agree within declared skew.
3. Pre-state selector matches the envelope, projection is complete (not `partial`), precondition was server-enforced or the risk is recorded, and `must_be_false_before` holds with an eligible pre-state.
4. For `done`: predicate type/version is known and evaluates true over the fresh post-state; observation meets policy tier, freshness window, nonce binding (or policy-approved unbound freshness), and independence-group requirements; content hash recomputes; causal anchor matches the action; no unresolved conflicting observation exists.
5. Evidence deduplication counts distinct `independence_group`s with eligible trust labels; attempt-only receipts and T0 acknowledgments are never counted toward a `done` requirement.
6. `refused`, `failed`, and `unknown` claims satisfy the evidence basis in §5; `unknown` is accepted as an honest terminal state, not treated as an error needing a guessed answer.
7. Redacted/committed-only fields are verified only to the extent opened; the predicate does not depend on withheld content unless the policy explicitly permits a commitment-level check.
8. If a future Aegis binding is claimed, the existing bundle passes its normal checks, the signed binding covers the canonical remote digest, and digest equality holds; missing/mismatched binding fails the combined claim.

**Reject (or fail closed to `unknown`) when any of these holds:**

- `done` rests only on self-reported UI, screenshot, HTTP `2xx`, or dispatch receipt.
- The post-state comes from the same session/surface as the success acknowledgment, is cached/pre-dispatch/stale, has `version <= pre.version`, reuses a nonce/observation ID, or cannot attribute the change to this action.
- Multiple evidence items from one `independence_group` are presented as independent or used to meet a two-source rule.
- Payload digest mismatches what was submitted; a transformation is opaque yet exact-payload content equality is claimed; target/account/tenant differs from the envelope.
- An idempotency key is reused with a different envelope/payload digest, or a retry lacks matching action/envelope/key linkage.
- Eligible observations conflict and no policy-defined resolution/counterparty evidence resolves them; flag `split_view_suspected` and refuse `done`.
- Unknown predicate/schema version, malformed digests, invalid signatures/ledger inclusion, or an unsigned sidecar is represented as an Aegis field.

## 15. Threat table

| Threat | Failure mode | Mitigation in this profile | Residual / not solved |
|---|---|---|---|
| Local diff silence | Zero local diff reported as no remote effect | Coverage statement; remote status `indeterminate` without remote evidence | Hidden channels outside mediation remain unobserved |
| Same-surface UI ack | Optimistic toast or stale DOM yields false `done` | T0 excluded; independent post-read required | Compromised or colluding UI/observer |
| Double counting | UI + HTTP + screenshot counted as three confirmations | `independence_group` dedupe; attempt-only label | Shared trust root subverts apparent diversity |
| Crash/timeout after send | Unknown outcome; blind retry duplicates | Pre-dispatch in-flight record; reconcile before retry; same idempotency key | Lost-response ambiguity; exactly-once impossible |
| Retry duplication | Double email/charge/upload | Receiver-enforced idempotency + attempt records | Key expiry, missing receiver support |
| Stale pre-state/race | Lost update or crediting another writer's change | ETag/version `If-Match`, `must_be_false_before`, causal anchor | Targets without concurrency control |
| Replay/backdating | Old valid observation reused for new action | Action-bound nonces, unique observation IDs, version advance, signed order | No trusted time or external anchor by default |
| Split view/equivocation | Provider shows actor success, observer different state | Distinct trust groups, counterparty receipt, conflict refusal | No global consistency without witnesses/provider proof |
| Wrong target/payload transform | Predicate satisfied for wrong recipient/amount/content | Canonical target selector, payload/wire digest, exact typed predicate | Adapter bugs and provider-side rewriting |
| Observer/provider collusion or compromise | Fabricated post-state evidence | Pinned observer keys, trust tiers, multi-source policy | Trust assumptions remain; no TEE/remote attestation |
| Privacy leak | Payload/recipient/secret exposed in ledger or hash dictionary attack | Opaque refs, salted commitments, redaction policy, data minimization | Metadata leakage; salt custody; no general ZK |
| Log truncation / sidecar spoof | Omitted attempts or fake Aegis attachment | Hash chain, explicit coverage, future signed binding + anchor | External anchoring/witnesses not shipped; no current binding |

## 16. Open research questions

1. What minimal, versioned predicate vocabulary covers the seven surfaces without becoming an unsafe general expression language; how are extensions negotiated and rejected?
2. How can causal attribution be proven when providers do not expose idempotency keys/request IDs (consumer email, social sites, legacy forms) or when concurrent writers produce identical content?
3. What algebra or lattice should combine evidence tiers, independence groups, trust labels, and freshness so verifiers cannot turn correlated citations into inflated confidence?
4. How can split-view-resistant remote reads be built without provider cooperation: signed provider read receipts, witness cosignatures over observations, transparency logs, or consistency proofs for mutable objects?
5. Which privacy-preserving techniques can prove non-numeric remote predicates (membership, recipient set, content equality) with practical selective disclosure, given `qat-passport` only covers ranges and `qat-zk` is not zero-knowledge?
6. How should browser/DOM/screenshot/accessibility-tree observations be normalized so computer-use evidence is neither gameable by page text nor overclaims pixel semantics?
7. What is the reconciliation algebra for multi-effect actions with partial commits, irreversible externalities, compensation residue, and cross-service sagas?
8. How should trusted ordering/freshness be batched or anchored economically for high-volume remote reads without a trusted timestamp per observation?

## 17. Conformance and test requirements (10)

C1. **Schema vectors:** accept the §13 example and valid minimal cases; reject unknown schema/version, unknown predicate type, invalid enum pairs, malformed digests, duplicate keys, and non-canonical payload encodings.
C2. **Local-diff silence:** a fixture mutates only remote state; Aegis shows zero file effects; a verifier requiring remote evidence must report remote `indeterminate` (never `done`/`unchanged`) when no remote record exists.
C3. **Same-surface rejection:** fixtures with only UI toast/screenshot/HTTP `2xx`/dispatch receipt cannot reach `done`; outcome stays `unknown` + `indeterminate`.
C4. **Double-count control:** two evidence items sharing an `independence_group` or request ID count once and fail a policy requiring two distinct groups; distinct groups pass.
C5. **Fresh observer and replay:** stale/cached/pre-dispatch observation, reused nonce, or `version <= pre.version` is rejected; a separate-session fresh read with matching hash/version/causal anchor succeeds.
C6. **Outcome matrix:** golden cases for `done/satisfied`, `refused/unchanged`, `failed/unchanged`, `failed/divergent`, `unknown/indeterminate`; all other pairs or unsupported transitions are rejected; conflicting eligible observations yield `unknown` + `split_view_suspected`.
C7. **Reconcile and retry:** crash fixtures at each window yield correct `unknown`/reconcile path; same key+payload retry records one effect; same key+different payload is rejected; receiver without idempotency support cannot claim at-most-once.
C8. **Typed predicates:** positive and negative fixtures for all seven §8 surfaces (wrong recipient, visibility, amount/currency, attendee set, row projection, form record, missing causal anchor) yield `divergent`/`failed`/`indeterminate` as specified.
C9. **Privacy/selective disclosure:** records without raw payload/identifiers verify; salted commitment verifies only with valid opening; wrong salt/payload fails; redacted/withheld fields cannot satisfy a predicate that requires them; no secret appears in exported evidence.
C10. **Aegis composition (future):** once a binding schema exists, tests must show valid combined bundles pass, mutated remote documents fail receipt/proof binding, missing required attachments fail closed, and legacy file-only Aegis bundles still verify unchanged.
