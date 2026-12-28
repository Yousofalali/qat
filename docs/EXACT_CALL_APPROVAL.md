# Exact-call approval binding (draft profile)

> **DESIGN DRAFT — NOT SHIPPED.** Nothing in this document is exposed by a CLI flag or wired into a receipt. It is a v3.1 design proposal for the roadmap item “Exact-call approvals and idempotency” (`ROADMAP.md`, P1, status *Planned · not claimed*). No compatibility, conformance, audit, or hardware-attestation claim is made.
>
> **Experimental companion prototype (not this wire profile).** [`crates/qat-approval/`](../crates/qat-approval/README.md) is a compile-tested library that exercises the same threat model (canonical action envelope, domain-separated digest, signed single-use ticket, expiry, nonce, replay registry). It deliberately uses its own `qat-approval.*` schemas and length-prefixed binary canonical grammar; it is **not** a JCS/WebAuthn implementation of this draft and is not wire-compatible with `qat-exact-call.*`. It is not integrated into the CLI, gateway, ledger or release receipts. This document remains the target profile for any future shipped claim.

**Working schema names (proposed):** `qat-exact-call.envelope/1`, `qat-exact-call.approval/1`, `qat-exact-call.binding/1`.
**Baseline inspected:** commit `033dcba`, `docs/AUTH_BINDING.md`, `docs/ATTESTATION_BINDING.md`, `docs/EAT_ATTESTATION.md`, `docs/ORACLE.md`, and the current `qat-oracle`, `qat-scope`, `qat-attest`, and `qat-aegis` sources.

## Answer to the reviewer

The reviewer is right about the shipped v3.0 surfaces. A valid receipt can prove that a pinned key signed bytes that commit to an authorization blob, a command invocation, and an execution context. It does **not** prove that the executed call equals one exact action a human authorized, under unchanged target and policy state, before expiry, and only once. `qat-oracle` binds a signed response to an arbitrary JSON action and `request_digest`, but its own documentation calls the result bearer evidence, not a single-use token; Aegis’s optional authorization binding is explicitly a hash commitment only. That is a signed-but-maybe-wrong gap at the authorization layer.

This draft closes the *equality and freshness* gap, not the *semantic intent* gap. A gate normalizes the real call into a typed canonical envelope, derives a deterministic approval view from that envelope plus exact normalized arguments, takes an approval signature over its digest with pinned approver/audience/nonce/expiry/single-use binding, re-computes all digests and target/policy state immediately before dispatch, binds a fresh 32-byte challenge and execution subject digest into EAT/CWT and the signed receipt, and consumes the approval atomically. It does not prove the approver understood the words, was honest or uncompromised, or that a malicious gate showed the truth. No shipped claim until the code, tests, vectors, and review listed below exist.

## 1. Problem statement and threat model

A signed receipt answers “what did the mediated boundary record?” It does not automatically answer “did the human approve *this* call?” The gap appears whenever an authorization artifact commits to a request id, a model summary, a differently canonicalized action, or a target state at a different time.

| Threat | Failure mode | Control in this profile | Residual |
|---|---|---|---|
| Confused deputy | Agent borrows the gate’s authority or reuses another principal’s approval | Bind `caller`, `audience`, `tool.server_id`, operation, and pinned approver role; gate checks caller identity and scope | Compromised gate or shared principal keys |
| Model paraphrase drift | Human sees “send the invoice” or a model summary; wire call differs | Gate-generated deterministic `approval_view` from the envelope + exact normalized arguments; security fields shown verbatim; never authorize a prose summary | Human misreads the view |
| Argument mutation | Arguments change after approval, or canonicalization is ambiguous | JCS canonical arguments digest recomputed from the exact normalized outbound payload; unknown fields/duplicate keys/float amounts fail closed | JCS/hash implementation bug; collision (assumed infeasible) |
| Recipient/amount swap | Altered account, currency, decimals, fee, or lookalike recipient passes the old digest | Typed `recipient` with normalized identity digest, exact `amount.minor_units`, `limits`; adapter cross-checks typed fields against arguments | Approver UI spoofing; confusable characters remain distinct and must be displayed verbatim |
| Target-state drift | Balance, row version, file tree, or browser observation changes after approval | `target_state_digest` re-observed immediately before dispatch; mismatch invalidates approval | TOCTOU race after final read unless target enforces version/precondition/CAS |
| Expiry / replay | Expired approval reused, or one approval funds several calls | Short expiry, `nonce`, atomic single-use consumption, fresh pre-execution challenge, exact EAT nonce matching | Rolled-back gate state; offline verifier cannot see unseen reuse |
| Approval forwarding | Approval copied to another session, tool, tenant, gate, or RP | Signed `audience`, `caller`, `tool`, `single_use_id`, and statement-bound WebAuthn challenge | Same principal/key holder can still forward intentionally |
| Compromised approver | Malware or a coerced approver signs a malicious envelope | Hardware/WebAuthn UV, limits, short expiry, separation of duties, optional quorum, revocation, anomaly logging; profile makes attribution possible | Cannot prevent a valid signature from a compromised approver |
| Operator collusion | Approver and executor fabricate an “approved” action | Separation of duties, pinned keys, independent transparency/consumption log, quorum policy for high-risk classes | Cryptography cannot prevent collusion; it can make it attributable and harder to hide |
| Gate/UI compromise | Gate signs the true envelope but displays a different page | Offline device displays the approval manifest digest; trusted-display option; out-of-band digest check | Not solved for a malicious commodity UI without trusted display |

## 2. What is bound, and to whom

The human-approved value is the **envelope digest** (`envelope_digest`), not a free-text question and not a model transcript. The approval is a signed statement binding that digest to: the **approver identity/key fingerprint and role** (“who”), the **gate/server/tenant/RP audience** (“where”), the **caller principal/agent/session** (“on whose behalf”), the **policy/scope snapshot** (“under what authority”), and a **single-use id, nonce, issue/expiry window** (“once, now”). The execution adds a fresh challenge and authorizes at most one dispatch.

An approval is accepted only when all of the following are equal or valid at dispatch: recomputed envelope digest, approval statement digest, typed arguments/recipient/amount/target/policy digests, current target-state digest, current policy/revocation state, audience/caller, time window, single-use state, and the pre-execution challenge carried by the attestation/receipt.

## 3. Canonical action envelope

The envelope is constructed by the trusted gate from the actual normalized call, **before** approval and execution. Raw arguments stay with the gate’s private intent record; receipts and transparency logs carry commitments, not raw arguments.

| Field | Required | Meaning |
|---|---|---|
| `schema` | yes | Exactly `qat-exact-call.envelope/1`; unknown schema fails closed. |
| `single_use_id` | yes | `ec-` + 32 lowercase hex (128-bit CSPRNG); consumed atomically at dispatch. |
| `intent_id` | yes | `int-` + 32 lowercase hex; references the pre-execution append-only intent record. It records provenance, not authority. |
| `caller` | yes | `{principal_id, agent_id, session_id?, workload_id?}`; approved on-behalf-of identity. |
| `audience` | yes | `{gate_id, server_id, tenant_id, rp_id?, origin?}`; pins the gate/service/tenant/RP allowed to use the approval. |
| `tool` | yes | `{server_id, tool_name, tool_version, schema_digest}`; prevents tool/server/schema substitution. |
| `operation` | yes | Exact canonical operation (e.g. `payments.transfer`); no wildcards or aliases. |
| `side_effect_class` | yes | Closed enum: `read_only`, `local_reversible`, `external_visible`, `financial_transfer`, `destructive`, `privilege_change`; drives ceremony and TTL policy. |
| `arguments_digest` | yes | `sha256:` digest of `qat-exact-call.args/v1` over the exact structured arguments the adapter will dispatch. |
| `target` | yes | `{kind, id, version?}`; resource/record/account/browser observation identity. |
| `target_state_digest` | yes | Digest of the canonical target observation at approval (version/ETag/ledger seq/observation id plus security-relevant fields). |
| `recipient` | yes | `null` or typed canonical `{kind, value, identity_digest?}`; never bind only a display name. |
| `amount` | yes | `null` or exact `{asset_or_currency, minor_units}` with integer string `minor_units`; floats, rounding, and implicit units forbidden. |
| `limits` | yes | `{max_amount_minor?, max_fee_minor?, max_calls: 1}` or tighter policy caps; exceeding any value denies. |
| `policy_scope` | yes | `{policy_id, policy_version, capability_token_id?, issuer_key_fingerprint?}` identifying the governing scope. |
| `policy_scope_digest` | yes | Digest of the canonical policy/scope snapshot evaluated at approval; re-checked against live grants and revocation. |
| `expected_postcondition` | yes | Typed read-back predicate or query reference plus expected digest; used to mark success, failure, or unknown. |
| `approval_view_digest` | yes | Digest of the deterministic review manifest generated from E plus exact normalized arguments under a pinned tool review schema; no model-authored paraphrase is trusted. |
| `nonce` | yes | 16 random bytes, lowercase hex; unique approval-instance nonce copied into the approval statement; distinct from the fresh 32-byte pre-execution `challenge` generated only after approval. |
| `issued_at` / `expires_at` | yes | Inclusive/exclusive Unix seconds; `expires_at > issued_at`; lower policy TTLs win (recommended ≤300 s for consequential calls). |
| `idempotency_key` | yes | Stable downstream key for this approved call; separate from the approval’s single-use state. |

The audit artifact is a **binding**, not a second copy of the envelope: it carries `envelope_digest`, `approval_digest`, approver key fingerprint, `single_use_id`, `target_state_digest`, `policy_scope_digest`, `idempotency_key`, `attempt_id`, the 32-byte `challenge`, and `execution_subject_digest`.

## 4. Canonicalization and domain separation

- **Profile:** RFC 8785 JSON Canonicalization Scheme over an I-JSON subset. UTF-8 only, no BOM, no duplicate object keys at any depth, no lone surrogates, no `NaN`/`Infinity`, object keys sorted by JCS/UTF-16 order, arrays order-preserving, no insignificant whitespace. The current `qat-oracle` canonicalizer explicitly is not full JCS; it must not be presented as the exact-call canonicalizer without revision.
- **Unicode:** strings must already be NFC and must not contain NUL, unpaired surrogates, or bidirectional/format controls in security-sensitive fields (`recipient`, `target.id`, `tool`, `operation`, `currency`). Do not case-fold or confusable-fold identifiers inside canonicalization; adapters normalize domains/account identifiers to their canonical wire form first and dispatch exactly that form. UI must show mixed-script/high-bit values verbatim or escaped.
- **Numbers:** timestamps/counts are integers; amounts are decimal integer strings in minor units with explicit currency/asset. Reject binary floats for money and all values outside the I-JSON safe integer range; reject `-0` and trailing non-JSON bytes. No unit conversion occurs after approval.
- **Limits:** canonical envelope ≤64 KiB, JSON depth ≤16, ≤256 object keys and ≤1024 scalar values per document, ordinary string ≤4 KiB (digests/identifiers fixed-size). Oversize, unknown top-level/nested fields, missing required fields, or duplicate keys reject with `MALFORMED_ENVELOPE`.
- **Discipline:** normalize once at the adapter boundary, record the envelope, and never mutate it. If the downstream tool would normalize differently (path resolution, whitespace trimming, decimal coercion), the gate computes the envelope from the final on-wire form or refuses.

Every preimage is `ASCII(domain) || 0x0A || JCS(value)` and every JSON digest is `sha256:` plus 64 lowercase hex. Raw 32-byte values are used only where the embedding protocol requires bytes (EAT claims, WebAuthn challenge, offline signature payload).

| Domain | Commits to |
|---|---|
| `qat-exact-call.envelope/v1` | Canonical envelope `E` → `envelope_digest` (the human-approved digest) |
| `qat-exact-call.args/v1` | Exact structured tool arguments → `arguments_digest` |
| `qat-exact-call.target-state/v1` | Adapter canonical target observation → `target_state_digest` |
| `qat-exact-call.policy-scope/v1` | Policy + capability grant snapshot → `policy_scope_digest` |
| `qat-exact-call.postcondition/v1` | Expected read-back predicate → postcondition digest |
| `qat-exact-call.view/v1` | Deterministic approval view manifest over E + exact arguments → `approval_view_digest` |
| `qat-exact-call.approval/v1` | Canonical approval statement → `approval_digest` |
| `qat-exact-call.approval-assertion/v1` | Offline/hardware signature payload over `approval_digest` |
| `qat-exact-call.execution/v1` | Envelope + approval + target + scope + single-use + attempt → `execution_subject_digest` |

## 5. Approval ceremonies and what each proves

| Ceremony | What the verifier checks | What it proves / does not prove |
|---|---|---|
| Hardware-backed approver key (secure element/FIDO2) | Pinned credential public key, signature over domain-separated `approval_digest`, user-presence and (for consequential calls) user-verification flags, authenticator counter monotonicity when supported | Possession of the hardware-bound key and a local touch/PIN/biometric; optional attestation proves key model/security level, not that the person understood the action |
| WebAuthn/passkey assertion | `webauthn.get` for pinned RP ID/origin; `clientDataJSON.challenge` decodes to the 32-byte `approval_digest`; UP=1, UV=1 for `external_visible` and above; credential ID/public key pinned to the approver; signCount checked when nonzero | An RP-bound credential with user verification signed this exact approval statement at this origin. Synced passkeys may be copied and often report signCount 0; this is not proof of one hardware device |
| Explicit offline approval | Detached COSE_Sign1/EdDSA over `qat-exact-call.approval-assertion/v1` + `approval_digest`, pinned approver key, audience/nonce/expiry compared out of band; user compares digest/fingerprint on an offline device | Deliberate signature by a pinned key holder over the exact statement. There is no RP origin check, so the signed audience and freshness fields do the work |
| Policy preauthorization | Pinned policy-authority key over a versioned policy/rule, deterministic predicate evaluation over `E`, policy scope digest, caps, expiry; gate records the evaluation digest | The action satisfied a pre-approved bounded rule; it is **not** human review of this instance. Allowed for `read_only`/bounded `local_reversible` only; never labeled human approval |

Minimum policy: `external_visible` requires WebAuthn UV or offline approval; `financial_transfer`, `destructive`, and `privilege_change` require UV/offline approval, exact typed recipient/amount, target-state digest, short expiry, and single use; higher-risk classes may require two distinct approver keys or an explicit quorum.

## 6. Binding flow

1. **Intent recorded before approval.** The gate intercepts the proposed call, normalizes the real arguments, and writes an append-only intent record (`intent_id`, caller/session, tool/operation, exact `arguments_digest`, `target_state_digest`, timestamp, ledger position) before asking for approval or dispatching. The record is evidence of prior intent, not authority. The model’s prose is not signed as authority; optional `intent_digest` may commit to it for audit.
2. **Envelope construction and freeze.** The adapter derives typed target/recipient/amount, target state, and policy scope; the gate builds canonical `E` referencing `intent_id`, validates limits, computes derived digests and the approval view manifest from `E` plus exact arguments under the pinned tool review schema, and stores the envelope privately. `single_use_id` and `nonce` are frozen here.
3. **Human-approved digest.** The gate renders that deterministic view manifest and presents `envelope_digest`, expiry, approver audience, and critical fields verbatim. The approver signs the approval statement (decision, envelope digest, audience, approver ID/key fingerprint, nonce, expiry, method). Ceremony verification runs before the approval is usable.
4. **Pre-dispatch equality check.** Immediately before dispatch, the gate re-observes target state and live scope/revocation, re-normalizes the **actual outbound payload**, recomputes every digest, and requires equality with `E`. Any mismatch invalidates the approval; the gate does not patch the envelope or ask the model to retry with the old approval.
5. **Fresh execution challenge and attestation.** The gate generates a new 32-byte CSPRNG `challenge` and `attempt_id`, computes `execution_subject_digest = H_EXEC(JCS({envelope_digest, approval_digest, target_state_digest, policy_scope_digest, single_use_id, attempt_id}))`, and requests an EAT/CWT with `eat_nonce = challenge` and `subject_digest = execution_subject_digest` (or records the equivalent signed execution statement when no attester is used). `qat-attest` already appraises pinned-key EATs with an exact nonce and subject digest; this profile adds the execution-subject preimage, not a claim that a hardware TEE attested it.
6. **Atomic consume and dispatch.** Compare-and-swap the single-use record `unused → claimed` with `attempt_id`, write the in-flight record, and only then dispatch the exact normalized payload with `idempotency_key`. A failed CAS is `APPROVAL_ALREADY_USED_OR_REVOKED`.
7. **Outcome and reconciliation.** Read back or query the target against `expected_postcondition`; store `succeeded`, `failed`, or `unknown` plus effect evidence. On timeout, reconcile using the idempotency key/read-back; never re-dispatch under the consumed approval.
8. **Receipt and verification.** The signed receipt carries the proposed `qat-exact-call.binding/1` object (or the exact-call fields under a new versioned receipt field) and the attestation binding. Offline verifiers check digest equality and signatures; online gates additionally check live scope, revocation, single-use, and clock policy.

## 7. Verification algorithm and error taxonomy

```text
verify_for_dispatch(raw_envelope, raw_args, approval, *, gate_cfg, now, store, attester):
  E = parse_strict_json(raw_envelope)            # duplicate keys/unknown fields/limits/NFC/ints
  require schema(E) == "qat-exact-call.envelope/1" else fail MALFORMED_ENVELOPE
  env_d = H("qat-exact-call.envelope/v1", JCS(E))
  if view_digest(E, raw_args) != E.approval_view_digest: fail APPROVAL_VIEW_MISMATCH
  if caller_audience(E) != gate_cfg.caller_audience: fail AUDIENCE_OR_CALLER_MISMATCH
  if H("qat-exact-call.args/v1", JCS(raw_args)) != E.arguments_digest:
      fail ARGUMENTS_DIGEST_MISMATCH
  typed = adapter_extract(E.tool, raw_args)       # pinned tool schema + normalization
  if typed.target != E.target or typed.recipient != E.recipient
     or typed.amount != E.amount or exceeds(E.limits):
      fail RECIPIENT_AMOUNT_OR_LIMIT_MISMATCH
  stmt = approval.statement
  if stmt.decision != "approved": fail APPROVAL_NOT_APPROVED
  if stmt.envelope_digest != env_d: fail ENVELOPE_DIGEST_MISMATCH
  if stmt.nonce != E.nonce: fail NONCE_MISMATCH
  if stmt.audience != E.audience: fail AUDIENCE_OR_CALLER_MISMATCH
  if stmt.expires_at != E.expires_at: fail APPROVAL_TIME_INVALID
  if not pinned_approver_allowed(stmt, E, gate_cfg):
      fail APPROVER_NOT_AUTHORIZED
  if not (E.issued_at <= approval.decided_at < now < E.expires_at):
      fail APPROVAL_TIME_INVALID
  appr_d = H("qat-exact-call.approval/v1", JCS(stmt))
  if not verify_ceremony(approval, appr_d, gate_cfg):   # WebAuthn/offline/policy per method
      fail APPROVAL_SIGNATURE_INVALID
  if observe_target_digest(E.target, now) != E.target_state_digest:
      fail TARGET_STATE_MISMATCH                  # include version/ETag/observation drift
  if live_scope_digest(E.caller, E.tool, E.operation, E.target, now) != E.policy_scope_digest:
      fail POLICY_SCOPE_INVALID                   # expired/revoked/widened/changed scope
  if store.get(E.single_use_id) != "unused": fail APPROVAL_ALREADY_USED_OR_REVOKED
  attempt_id = new_id("att-"); challenge = csprng(32)
  exec_d = H("qat-exact-call.execution/v1", JCS({env_d, appr_d, E.target_state_digest,
              E.policy_scope_digest, E.single_use_id, attempt_id}))
  if not attester.appraises_pinned(nonce=challenge, subject_digest=exec_d, now=now):
      fail CHALLENGE_OR_ATTESTATION_MISMATCH
  if not store.cas(E.single_use_id, "unused" -> "claimed", attempt_id):
      fail APPROVAL_ALREADY_USED_OR_REVOKED
  return DispatchGrant(env_d, appr_d, exec_d, challenge, E.idempotency_key, attempt_id)
  # caller writes in-flight record, dispatches exact bytes, then records outcome
```

**Offline/historical verification** recomputes the same digests from the disclosed envelope/statement/args (or checks equality of disclosed digests), verifies approver/receipt signatures under pinned keys, appraises embedded EAT at embedded or chosen time, and checks `eat_nonce == challenge`, `subject_digest == exec_d`, and equality of `envelope_digest`/`approval_digest` across approval and receipt. It proves no *unseen* reuse only if a signed consumption/transparency record is supplied; absence of a record is not proof of single use.

| Error code | Trigger / required response |
|---|---|
| `MALFORMED_ENVELOPE` | Schema, strict JSON/JCS, NFC, unknown field, duplicate key, float amount, or size/depth limit violation; refuse and record raw-input digest only |
| `AUDIENCE_OR_CALLER_MISMATCH` | Approval presented by another gate/server/tenant/RP/caller/session; refuse, never forward |
| `APPROVER_NOT_AUTHORIZED` | Key not pinned, wrong role/principal, or policy preauth disallowed for this class |
| `APPROVAL_NOT_APPROVED` | Missing statement or signed decision is `denied`; never dispatch |
| `APPROVAL_VIEW_MISMATCH` | Reconstructed deterministic view manifest (E + disclosed arguments) does not match `approval_view_digest`; refuse |
| `APPROVAL_SIGNATURE_INVALID` | WebAuthn/offline/policy assertion fails signature, UP/UV, RP/origin, or challenge checks; refuse |
| `APPROVAL_TIME_INVALID` | Not yet issued, expired (`now >= expires_at`), decided outside window, or clock skew outside policy; refuse |
| `ENVELOPE_DIGEST_MISMATCH` | Recomputed canonical envelope differs from the signed approval statement; invalidate |
| `ARGUMENTS_DIGEST_MISMATCH` | Actual normalized outbound arguments differ from `arguments_digest`; invalidate |
| `RECIPIENT_AMOUNT_OR_LIMIT_MISMATCH` | Typed recipient/amount/target disagrees with arguments or exceeds a limit/cap; refuse |
| `TARGET_STATE_MISMATCH` | Live target digest/version/ETag/observation differs from approval; invalidate and require new approval |
| `POLICY_SCOPE_INVALID` | Policy version changed, capability revoked/expired, scope widened/insufficient, or digest mismatch; refuse |
| `NONCE_MISMATCH` | Approval nonce or statement-bound challenge differs from envelope/assertion; refuse |
| `APPROVAL_ALREADY_USED_OR_REVOKED` | Single-use record not `unused`, CAS lost, or revocation entry exists; refuse |
| `CHALLENGE_OR_ATTESTATION_MISMATCH` | EAT nonce mismatch/reuse, subject-digest mismatch, signature/time/measurement appraisal failure, or missing required binding; refuse |
| `IDEMPOTENCY_CONFLICT` | Same idempotency key already bound to different digest/outcome; stop and reconcile |
| `POSTCONDITION_MISMATCH` / `OUTCOME_INDETERMINATE` | Read-back differs from expected postcondition or cannot determine dispatch result; mark incident/unknown, no blind retry |

## 8. Replay, single-use, and idempotency semantics

- **Approval consumption is at-most-once dispatch.** `single_use_id` is consumed by an atomic CAS before any bytes leave the gate. A crash after `claimed` burns the approval; it is not auto-restored. Recovery may produce evidence that nothing was dispatched, but the old approval is still not reused for a new attempt.
- **Idempotency is a separate contract with the target.** `idempotency_key` is stable for one approved call and passed on the outbound request. If the transport retries within the same claimed attempt, the target deduplicates. If the target lacks idempotency, the gate reads back by the typed query; if that is also impossible, the outcome stays `unknown` and requires a new approval/manual remediation.
- **Replay windows.** Approval assertions are valid only inside `[issued_at, expires_at)` with a small explicit clock-skew policy; expired approvals fail even if the target digest still matches. Replay inside the window fails on single-use state or a changed target/policy/challenge. If the single-use store is rolled back, the online gate can be fooled; external anchoring/consumption witnesses are required for cross-host replay resistance, not claimed here.
- **No exactly-once claim.** A lost response after a side effect is inherently ambiguous. The profile promises single-use authorization, stable idempotency keys, and explicit `unknown` outcomes with read-back/reconciliation — not magical exactly-once external effects.

## 9. Privacy

Receipts, transparency entries, and error logs carry domain-separated digests and the minimum labels (`single_use_id`, `attempt_id`, side-effect class, decision, error code), not raw arguments, free-text purpose, credentials, or full recipient identifiers. Digests are commitments, not encryption: low-entropy values (amounts, small enums, known recipients) are guessable, and `arguments_digest` reveals equality. Do not place secrets in arguments; adapters replace credentials with handles. If hiding is required, use salted per-field commitments with controlled openings and keep raw envelopes encrypted at rest under a separate retention policy. EAT/CWT bindings are public JSON — never embed secret claims or raw personal data in them.

## 10. Integration points with existing QAT (no invented APIs)

| Existing surface | Current fact | Proposed exact-call relationship |
|---|---|---|
| `qat-oracle` (`qat-oracle.request/1`, `.response/1`) | Signs arbitrary `action` JSON and `action_digest` (`qat-oracle.action/1`); response binds `request_digest` + `action_digest`; TTL checked at respond/status; responses are bearer evidence, not single-use; canonicalizer is not full JCS | Use as the approval ceremony/receipt envelope only with a new versioned profile or dual commitment: `oracle.action_digest` plus `exact_call.envelope_digest`. Do not claim current responses enforce exact-call equality, execution-time expiry, target state, or single use |
| `qat-scope` | Signed capability tokens grant operation + target categories (IP/CIDR/domain/process/binary hash), TTL, revocation | `policy_scope_digest` commits to the evaluated grant/token (id, issuer key, grants, expiry); exact-call approval must be **within** scope and never widens it. Check scope again at dispatch |
| `qat-attest` | Pinned-key COSE_Sign1 EAT/CWT appraisal; exact `eat_nonce`, `measurement`, `subject_digest`, time claims; no replay database; software-testable | Reuse the appraiser unchanged with `eat_nonce = challenge` and `subject_digest = execution_subject_digest` (new preimage domain/profile). This proves pinned-key freshness binding, not hardware root or human approval |
| `qat-aegis` receipt | Optional `authorization` is hash-only (`wag-token`/`agent-passport` digest + metadata) and does not validate the artifact; optional `attestation` binds Aegis pre-exec context (`before_root`, `policy_hash`, `operation`, `workspace`); receipt id/ledger proof cover embedded fields | Future signed receipt should carry a new versioned exact-call binding field covered by receipt id/ledger signature, with strict verifier requiring it. Do not overload `authorization.digest` to imply validated approval. If exact-call wraps Aegis, `execution_subject_digest` must commit to the Aegis context digest or be an explicit additional digest |
| Proxy ledger / redacted proofs | Routed calls recorded with argument commitments; redacted proofs are salted commitments, not encryption/ZK | Log `envelope_digest`/`approval_digest`/error code alongside existing decision nodes if implemented; preserve current proof formats by versioning, not silent mutation |

No code, CLI command, schema constant, crate API, or verifier flag described here exists today.

## 11. Non-goals

- Does not prove the user’s natural-language intent, comprehension, competence, sobriety, good faith, or lack of coercion.
- Does not stop a malicious or compromised approver, a coerced approver, key theft, or collusion; it can attribute key use and constrain blast radius.
- Does not protect against a malicious/compromised gate, OS, RNG, clock, or approval UI that signs one envelope while showing another; trusted display/out-of-band checks are separate.
- Does not prevent TOCTOU after the final target read unless the target enforces version/precondition/CAS.
- Does not provide exactly-once external effects, atomicity across gate and target, or recovery from a rollback of the single-use store.
- Does not create hardware-rooted attestation, trusted time, key discovery/revocation, transparency witnesses, or WAG/OAuth/DPoP validation.
- Does not validate policy wisdom/legal authority or cover unproxied tool calls that bypass the gate; coverage statements remain mandatory.
- Does not make SHA-256 collision-resistant beyond its normal assumption, nor hide low-entropy arguments merely by hashing them.

## 12. JSON example (abridged; zero/placeholder hex is illustrative, not a test vector)

```json
{
  "envelope": {
    "schema": "qat-exact-call.envelope/1",
    "single_use_id": "ec-0123456789abcdef0123456789abcdef",
    "intent_id": "int-0123456789abcdef0123456789abcdef",
    "caller": {"principal_id": "user-1042", "agent_id": "agent-ap-7", "session_id": "sess-2041"},
    "audience": {"gate_id": "gate-prod-01", "server_id": "payments-mcp", "tenant_id": "tenant-a", "rp_id": "gate.example"},
    "tool": {"server_id": "payments-mcp", "tool_name": "payments.transfer", "tool_version": "1.4.2", "schema_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
    "operation": "payments.transfer",
    "side_effect_class": "financial_transfer",
    "arguments_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "target": {"kind": "account", "id": "acct_9f3a", "version": "ledger-991"},
    "target_state_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "recipient": {"kind": "account", "value": "acct_2b71", "identity_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
    "amount": {"asset_or_currency": "USD", "minor_units": "125000"},
    "limits": {"max_amount_minor": "125000", "max_fee_minor": "250", "max_calls": 1},
    "policy_scope": {"policy_id": "payments-standard", "policy_version": "3", "capability_token_id": "scope-0123456789abcdef0123456789abcdef"},
    "policy_scope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "expected_postcondition": {"kind": "ledger_entry_present", "query_ref": "invoice:2041", "expected_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
    "approval_view_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "nonce": "0123456789abcdef0123456789abcdef",
    "issued_at": 1800000000,
    "expires_at": 1800000180,
    "idempotency_key": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
  },
  "approval": {
    "schema": "qat-exact-call.approval/1",
    "statement": {
      "decision": "approved",
      "envelope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
      "audience": {"gate_id": "gate-prod-01", "rp_id": "gate.example"},
      "approver_id": "ops:payments-approver-3",
      "approver_key_fingerprint": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
      "nonce": "0123456789abcdef0123456789abcdef",
      "expires_at": 1800000180,
      "auth_method": "webauthn"
    },
    "assertion": {"credential_id": "cred-7", "rp_id": "gate.example", "origin": "https://gate.example", "challenge": "<base64url(32-byte approval_digest)>", "signature": "<base64url>", "up": true, "uv": true, "sign_count": 41},
    "decided_at": 1800000042
  },
  "binding": {
    "schema": "qat-exact-call.binding/1",
    "envelope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "approval_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "approver_key_fingerprint": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "single_use_id": "ec-0123456789abcdef0123456789abcdef",
    "target_state_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "policy_scope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "idempotency_key": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "attempt_id": "att-0123456789abcdef0123456789abcdef",
    "challenge": "0000000000000000000000000000000000000000000000000000000000000001",
    "execution_subject_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
  },
  "eat_claims": {"eat_nonce": "0000000000000000000000000000000000000000000000000000000000000001", "subject_digest": "0000000000000000000000000000000000000000000000000000000000000000"}
}
```

## 13. Test vectors and conformance cases (required)

| ID | Case | Expected |
|---|---|---|
| `TV-01` | Permuted object key order, whitespace, escape spellings of the same strings | Identical canonical bytes and `envelope_digest` |
| `TV-02` | Duplicate key, unknown field, float amount, non-NFC identifier, oversized document | `MALFORMED_ENVELOPE`, fail closed |
| `TV-03` | Change amount by one minor unit, swap recipient, alter currency/decimals | `ARGUMENTS_DIGEST_MISMATCH` and/or `RECIPIENT_AMOUNT_OR_LIMIT_MISMATCH` |
| `TV-04` | Same canonical bytes under two domains (envelope vs args vs approval) | Distinct digests; cross-domain signature fails |
| `TV-05` | Forward approval to another gate, tenant, RP ID, tool version, or caller session | `AUDIENCE_OR_CALLER_MISMATCH` / `APPROVER_NOT_AUTHORIZED` |
| `TV-06` | Target version/ETag/observation changes between approval and dispatch | `TARGET_STATE_MISMATCH`; old approval invalid |
| `TV-07` | Capability revoked, expired, narrowed, policy version changed, scope digest mismatched | `POLICY_SCOPE_INVALID` |
| `TV-08` | `now == expires_at`, future `decided_at`, clock skew boundary | `APPROVAL_TIME_INVALID`; explicit skew only |
| `TV-09` | Replay same approval inside window; concurrent CAS from N workers; replay after crash | One winner; others `APPROVAL_ALREADY_USED_OR_REVOKED`; burnt claim not auto-restored |
| `TV-10` | Reused/wrong EAT `eat_nonce`, wrong `subject_digest`, expired EAT, unpinned key | `CHALLENGE_OR_ATTESTATION_MISMATCH` using software test attesters |
| `TV-11` | WebAuthn wrong origin/RP ID, missing UV, wrong credential, altered `clientDataJSON` | `APPROVER_NOT_AUTHORIZED` or `APPROVAL_SIGNATURE_INVALID` |
| `TV-12` | Crash after claim, timeout after downstream commit, lost response | No blind retry; `OUTCOME_INDETERMINATE`; read-back with idempotency key |
| `TV-13` | Policy preauthorization used for `financial_transfer` above cap or `privilege_change` | `POLICY_SCOPE_INVALID`, never reported as human approval |
| `TV-14` | Tamper binding fields inside signed receipt; omit binding under strict verification | Receipt id/ledger check fails or strict verifier rejects missing exact-call binding |
| `TV-15` | Disclose raw args matching `arguments_digest`; verify redacted receipt; test guessed low-entropy amount | Disclosure passes; redacted receipt hides nothing beyond digest; privacy note holds |

## 14. Rollout steps and required tests before any shipped claim

1. **Specification only (this draft).** Land schemas, threat model, vectors, and the reviewer answer; keep ROADMAP status *Planned · not claimed*; change no existing verifier defaults.
2. **Deterministic library + offline conformance.** Implement strict parser/JCS/digest/domain functions and pass RFC 8785 vectors plus `TV-01..05`, `TV-15`; property tests for idempotence, order independence, domain separation, Unicode/NFC rejection, limits, and fuzzing of parser/JCS. Exact-call canonicalization must not silently replace `qat-oracle`’s existing canonicalizer.
3. **Ceremony verification tests.** Fixed test keys for WebAuthn ES256/EdDSA assertions (origin/RP/UP/UV/challenge/counter), offline COSE signatures, pinned approver roles, policy preauthorization caps; negative `TV-11`, `TV-13`.
4. **Gate shadow mode.** Compute envelopes, target/scope digests, and would-be decisions at a real gate without blocking; log only synthetic/approved fields; measure false invalidation and TOCTOU behavior. No production enforcement claim yet.
5. **Online gate enforcement and concurrency.** Integrate exact dispatch-payload recomputation, live target read-back, scope/revocation check, atomic single-use store, in-flight record, and EAT challenge binding; pass `TV-06..10`, concurrent CAS, crash-before/after-dispatch, and clock-skew tests. Keep target-side precondition/idempotency where available.
6. **Receipt/verifier integration and parity.** Add a new versioned receipt field plus strict opt-in verifier check covered by receipt id/ledger proof; legacy receipts unchanged. Publish independent Python/JS/Go verifier parity against all vectors, fuzz failures, and `TV-14`; preserve signed evidence of every test run.
7. **External review and claim gate.** Before saying “shipped,” complete an external security review, publish residual risks and coverage limits (including gate compromise and collusion), and ship a command, test, or receipt in tree proving the end-to-end path from intent record to approval to single-use dispatch to reconciled receipt. Until then this page remains a design draft.
