# Exact-call approval binding (draft profile)

> **DESIGN DRAFT — NOT SHIPPED.** This document's `qat-exact-call.*` profile is not implemented or exposed as a shipping feature. It is a v3.1 design proposal for the roadmap item “Exact-call approvals and idempotency” (`ROADMAP.md`, P1, status *Planned · not claimed*). No compatibility, conformance, audit, or hardware-attestation claim is made.
>
> **Experimental companion prototype (not this wire profile).** [`crates/qat-approval/`](../crates/qat-approval/README.md) is a compile-tested library exercising part of the threat model: canonical action envelope, domain-separated digest, Ed25519 single-use ticket, expiry/nonce, durable file registry, pinned-key WebAuthn assertion checks (ES256/EdDSA) and a local credential-registry role policy. An experimental `qat approve` CLI and approval-gated dispatch wrapper exist in the working tree; Aegis can hash-bind the local approval-evidence record as `approval-evidence`. It deliberately uses its own `qat-approval.*` schemas and canonical grammar; it is **not** the JCS/WebAuthn attestation ceremony or wire-compatible `qat-exact-call.*` profile. It is not part of released v3.0.0 or a signed release feature. This document remains the target profile for any future shipped claim.

**Working schema names (proposed):** `qat-exact-call.envelope/1`, `qat-exact-call.intent/1`, `qat-exact-call.approval/1`, `qat-exact-call.approval-statement/1`, `qat-exact-call.execution-statement/1`, `qat-exact-call.binding/1`.
**Baseline inspected:** commit `033dcba`, `docs/AUTH_BINDING.md`, `docs/ATTESTATION_BINDING.md`, `docs/EAT_ATTESTATION.md`, `docs/ORACLE.md`, and the current `qat-oracle`, `qat-scope`, `qat-attest`, and `qat-aegis` sources.

## Answer to the reviewer

The reviewer is right about the shipped v3.0 surfaces. A valid receipt can prove that a pinned key signed bytes that commit to an authorization blob, a command invocation, and an execution context. It does **not** prove that the executed call equals one exact action a human authorized, under unchanged target and policy state, before expiry, and only once. `qat-oracle` binds a signed response to an arbitrary JSON action and `request_digest`, but its own documentation calls the result bearer evidence, not a single-use token; Aegis’s optional authorization binding is explicitly a hash commitment only. That is a signed-but-maybe-wrong gap at the authorization layer.

This draft closes the *equality and freshness* gap, not the *semantic intent* gap. A gate records a signed intent record, normalizes the real call into a typed canonical envelope, derives a non-circular deterministic `view_digest` from that envelope plus exact normalized arguments, takes an approval signature over the statement (including `decided_at`) with pinned approver/credential/role/audience/nonce/expiry/single-use binding, re-computes all digests and target/policy state immediately before dispatch, binds an explicit attestation mode and a fresh 32-byte challenge/execution subject digest into EAT/CWT or a separately labeled local statement, and consumes the approval atomically. It does not prove the approver understood the words, was honest or uncompromised, or that a malicious gate showed the truth. No shipped claim until the code, tests, vectors, and review listed below exist.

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

An approval is accepted only when all of the following are equal or valid at dispatch: resolved signed intent record, recomputed envelope digest, signed view digest, approval statement digest, typed arguments/recipient/amount/target/policy digests, current target-state digest, current policy/revocation state, audience/caller, signed time window, single-use state, and the pre-execution challenge carried by the selected attestation mode.

## 3. Canonical action envelope

The envelope is constructed by the trusted gate from the actual normalized call, **before** approval and execution. Raw arguments stay with the gate’s private intent record; receipts and transparency logs carry commitments, not raw arguments.

| Field | Required | Meaning |
|---|---|---|
| `schema` | yes | Exactly `qat-exact-call.envelope/1`; unknown schema fails closed. |
| `single_use_id` | yes | `ec-` + 32 lowercase hex (128-bit CSPRNG); consumed atomically at dispatch. |
| `intent_id` | yes | `int-` + 32 lowercase hex; references the signed pre-execution append-only intent record. It records provenance, not authority. |
| `intent_record_digest` | yes | `sha256:` digest of the signed intent record body (§6.1); verifier resolves `intent_id`, recomputes this digest, and checks the linked fields before dispatch. |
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
| `policy_scope` | yes | `{policy_id, policy_version, capability_token_id?, issuer_key_fingerprint?, approver_registry_digest}` identifying the governing scope and pinned approver registry snapshot. |
| `policy_scope_digest` | yes | Digest of the canonical policy/scope snapshot evaluated at approval; re-checked against live grants and revocation. |
| `expected_postcondition` | yes | Typed read-back predicate/query plus expected digest, embedded verbatim in E and covered by `envelope_digest`; evaluated after dispatch to mark success, failure, or unknown. |
| `nonce` | yes | 16 random bytes, lowercase hex; unique approval-instance nonce copied into the approval statement; distinct from the fresh 32-byte pre-execution `challenge` generated only after approval. |
| `issued_at` / `expires_at` | yes | Inclusive/exclusive Unix seconds; `expires_at > issued_at`; lower policy TTLs win (recommended ≤300 s for consequential calls). |
| `idempotency_key` | yes | Stable downstream key for this approved call; separate from the approval’s single-use state. |

The audit artifact is a **binding**, not a second copy of the envelope: it carries `envelope_digest`, `view_digest`, `approval_digest`, `approver_id`, `approver_role`, `approver_key_fingerprint`, `credential_id`, `auth_method`, `single_use_id`, `target_state_digest`, `policy_scope_digest`, `idempotency_key`, `attempt_id`, the 32-byte `challenge` (64 lowercase hex), `execution_subject_digest`, `attestation_mode`, and `attestation_evidence_digest`.

## 4. Canonicalization and domain separation

- **Profile:** RFC 8785 JSON Canonicalization Scheme over an I-JSON subset. UTF-8 only, no BOM, no duplicate object keys at any depth, no lone surrogates, no `NaN`/`Infinity`, object keys sorted by JCS/UTF-16 order, arrays order-preserving, no insignificant whitespace. Parse the **raw transport bytes** with a strict duplicate-rejecting parser before building any map; last-wins parsers (`serde_json::Value` defaults) are insufficient. Reject `-0`, non-I-JSON numbers, and trailing bytes. The current `qat-oracle` canonicalizer explicitly is not full JCS; it must not be presented as the exact-call canonicalizer without revision.
- **Unicode:** strict profile does not normalize input: strings must already be NFC and must not contain NUL, unpaired surrogates, or bidirectional/format controls in security-sensitive fields (`recipient`, `target.id`, `tool`, `operation`, `currency`). Reject non-NFC with `MALFORMED_ENVELOPE`; revalidate byte limits after any adapter pre-normalization, and dispatch exactly the bytes that were signed. Do not case-fold or confusable-fold identifiers inside canonicalization; UI must show mixed-script/high-bit values verbatim or escaped.
- **Numbers:** timestamps/counts are integers; amounts are decimal integer strings in minor units with explicit currency/asset. Reject binary floats for money and all values outside the I-JSON safe integer range. No unit conversion occurs after approval.
- **Limits:** canonical envelope ≤64 KiB, JSON depth ≤16, ≤256 object keys and ≤1024 scalar values per document, ordinary string ≤4 KiB (digests/identifiers fixed-size). Oversize, unknown top-level/nested fields, missing required fields, non-NFC, or duplicate keys reject with `MALFORMED_ENVELOPE`.
- **Discipline:** normalize once at the adapter boundary, record the envelope, and never mutate it. If the downstream tool would normalize differently (path resolution, whitespace trimming, decimal coercion), the gate computes the envelope from the final on-wire form or refuses.

Every preimage is `ASCII(domain) || 0x0A || JCS(value)` and every JSON digest field is `sha256:` plus 64 lowercase hex. `raw32(D)` decodes that suffix to exactly 32 bytes (reject wrong prefix/length); `nonce` is 32 lowercase hex for 16 random bytes; execution `challenge` in JSON is 64 lowercase hex for 32 random bytes; EAT/CWT `eat_nonce` and `subject_digest` are CBOR byte strings carrying the raw 32 bytes (qat-attest JSON appraisal renders 64 hex without prefix); WebAuthn `clientDataJSON.challenge` is base64url-no-padding of `raw32(approval_digest)`. Never feed ASCII `sha256:...` into EAT or WebAuthn byte fields.

| Domain | Commits to |
|---|---|
| `qat-exact-call.envelope/v1` | Canonical envelope `E` (which has no view-digest field) → `envelope_digest` (the human-approved digest) |
| `qat-exact-call.intent/v1` | Signed intent-record body `I` (without `signature`) → `intent_record_digest` |
| `qat-exact-call.args/v1` | Exact structured tool arguments → `arguments_digest` |
| `qat-exact-call.target-state/v1` | Adapter canonical target observation → `target_state_digest` |
| `qat-exact-call.policy-scope/v1` | Policy + capability grant + approver-registry snapshot → `policy_scope_digest` |
| `qat-exact-call.approver-registry/v1` | Pinned approver registry snapshot → `approver_registry_digest` |
| `qat-exact-call.view/v1` | `{"schema":"qat-exact-call.view-input/1","envelope":E,"arguments":raw_args}` → `view_digest` (non-circular: E has no view field; pinned review schema renders the manifest) |
| `qat-exact-call.approval/v1` | Canonical approval statement → `approval_digest` |
| `qat-exact-call.approval-assertion/v1` | Offline/hardware signature payload over `approval_digest` |
| `qat-exact-call.execution/v1` | Envelope + approval + target + scope + single-use + attempt + `attestation_mode` → `execution_subject_digest` |
| `qat-exact-call.execution-statement/v1` | Canonical no-attester local statement → `attestation_evidence_digest` |

## 5. Approval ceremonies and what each proves

| Ceremony | What the verifier checks | What it proves / does not prove |
|---|---|---|
| WebAuthn/passkey assertion (hardware security key, platform authenticator, or synced passkey) | Registry entry and pinned credential public key; strict `client_data_json_b64url` fields: `type=="webauthn.get"`, `challenge==base64url_no_pad(raw32(approval_digest))`, exact pinned `origin`, `crossOrigin` false; `authenticator_data_b64url`: bytes 0..32 = `SHA-256(rp_id)`, flags UP=1 and UV=1 for `external_visible`+, signCount checked/updated when nonzero; verify signature over `authenticator_data || SHA-256(client_data_json)` per WebAuthn (ES256 ASN.1 DER, EdDSA raw 64 bytes) | RP-bound credential holder with user verification signed this exact approval statement at this origin. Synced passkeys may be copied and often report signCount 0; optional hardware attestation proves key model/security level, not comprehension |
| Hardware-backed key or explicit offline approval (COSE_Sign1) | Registry entry, pinned key, `cose_sign1_b64url` decoding to tag-18 COSE_Sign1 with attached payload `ASCII("qat-exact-call.approval-assertion/v1") || 0x0A || raw32(approval_digest)`, protected header `{1: alg}` (`-7` ES256 or `-8` EdDSA) matching the pinned key, empty unprotected headers and empty external AAD; verify RFC 9052 signature (ES256 raw 64-byte `r||s` or EdDSA 64 bytes); reject detached payloads, unknown critical headers, and trailing CBOR | Deliberate signature by a pinned key holder over the exact statement; no RP origin check, so signed audience/nonce/expiry and the pinned registry do the work; user should compare digest/fingerprint out of band |
| Policy preauthorization | Same COSE_Sign1 assertion, but registry entry has role `policy-authority`; only `read_only` or bounded `local_reversible`; gate verifies signed policy/rule evaluation digest equals `policy_scope_digest` and caps/expiry hold | Action satisfied a pre-approved bounded rule; it is **not** human review of this instance and is never labeled human approval |

**Pinned approver registry.** Gate config pins a versioned registry mapping `credential_id` → `{kind, public_key_alg, canonical_public_key, approver_id, approver_role, approver_key_fingerprint, allowed_audiences, allowed_rp_ids, allowed_origins, allowed_side_effect_classes, not_before, not_after, status}`. `approver_key_fingerprint = "sha256:" + SHA-256(canonical_public_key)` (EdDSA 32 raw bytes; ES256 65-byte uncompressed SEC1 `0x04||X||Y`). The signed statement must equal the registry entry's `approver_id`, `approver_role`, `approver_key_fingerprint`, `credential_id`, permitted audience, and side-effect class; unknown/revoked/expired credential, wrong role/fingerprint/audience, or disallowed class fails `APPROVER_NOT_AUTHORIZED`. `policy_scope.approver_registry_digest` commits to the snapshot. No self-declared approver name or role is trusted without the registry.

Per-class policy (tighter caps win): `read_only` ≤3600 s policy preauth allowed; `local_reversible` ≤600 s policy preauth or WebAuthn UV; `external_visible` ≤300 s WebAuthn UV or COSE; `financial_transfer` ≤180 s WebAuthn UV or COSE plus exact typed recipient/amount/limits, target-state digest, and single use; `destructive`/`privilege_change` ≤120 s WebAuthn UV or COSE, target-state digest, single use, and optional two-approver quorum. Longer TTL or wrong ceremony fails `APPROVER_NOT_AUTHORIZED`/`POLICY_SCOPE_INVALID`.

### 5.1 Human-checkable approval view (public-review addition)

Exact digest equality is not comprehension. Following a proposal by public reviewer **u/Resident-Log-4754** (2026-12-28), the approval presentation has a separate human-factors layer:

- The gate renders the approval view deterministically from the same canonical envelope `E` and normalized arguments it asks the human to approve. The **model does not write this restatement**; renderer/template version is pinned, and `view_digest` commits to the canonical view input.
- The view spells out in plain language: the exact action; recipient/target identity; amount or ceiling; side-effect class; expected postcondition; expiry; and material non-goals / what will not change. Where a scope would allow a wider set than the specific intent (for example a domain versus one person), the view must say so explicitly.
- The approval statement covers `view_digest`; the UI shows a short digest/fingerprint prefix so a substituted screen or payload mismatch is at least detectable. A model-written summary is not an approval artifact (conformance cases C12 in the remote-effect draft and TV-04/approval-summary tests here).
- Limits: this gives a human a fair chance to catch a signed-but-wrong action before dispatch. It does **not** prove semantic understanding or attention; approval fatigue and malicious/compromised UI remain open risks. It remains a design requirement, not implemented UI behavior.

## 6. Binding flow

1. **Intent recorded before approval.** The gate intercepts the proposed call, normalizes the real arguments, and writes a signed append-only intent record `qat-exact-call.intent/1` (`intent_id`, `gate_id`, caller, tool, operation, `arguments_digest`, `target_state_digest`, `recorded_at`, `gate_key_fingerprint`) before asking for approval or dispatching. `intent_record_digest = H("qat-exact-call.intent/v1", JCS(body))`; `gate_signature` is an Ed25519 signature by the pinned gate key over `ASCII("qat-exact-call.intent-assertion/v1") || 0x0A || raw32(intent_record_digest)`. The record is evidence of prior intent, not authority; model prose is not signed as authority.
2. **Envelope construction and freeze.** The adapter derives typed target/recipient/amount, target state, and policy scope; the gate builds canonical `E` referencing `intent_id` and `intent_record_digest`, validates limits, computes `view_digest = H("qat-exact-call.view/v1", JCS({"schema":"qat-exact-call.view-input/1","envelope":E,"arguments":raw_args}))` and the deterministic manifest under the pinned tool review schema, then stores the envelope privately. `E` contains no view-digest field, so this preimage is non-circular; `single_use_id` and `nonce` are frozen here.
3. **Human-approved digest.** The gate renders that deterministic view manifest and presents `envelope_digest`, `view_digest`, expiry, approver audience, and critical fields verbatim. The approver signs the approval statement: `schema`, `decision`, `envelope_digest`, `view_digest`, full `audience`, `approver_id`, `approver_role`, `approver_key_fingerprint`, `credential_id`, `nonce`, `expires_at`, `decided_at`, and `auth_method`. Ceremony verification and pinned-registry authorization run before the approval is usable.
4. **Pre-dispatch equality check.** Immediately before dispatch, the gate resolves and verifies the signed intent record against `E` (including `recorded_at <= decided_at`), re-observes target state and live scope/revocation, re-normalizes the **actual outbound payload**, recomputes arguments/typed/view/envelope digests, and requires equality. Any mismatch invalidates the approval; the gate does not patch the envelope or retry under the old approval.
5. **Fresh execution challenge and attestation mode.** The gate generates a new 32-byte CSPRNG `challenge` and `attempt_id`, then computes `execution_subject_digest = H("qat-exact-call.execution/v1", JCS({schema:"qat-exact-call.execution-context/1", envelope_digest, approval_digest, target_state_digest, policy_scope_digest, single_use_id, attempt_id, attestation_mode}))`. Policy must select exactly one mode: `eat_required` requires a pinned-key EAT/CWT appraised with `eat_nonce = raw32(challenge)` and `subject_digest = raw32(execution_subject_digest)`; unavailable/failed appraisal refuses with no fallback. `local_statement` is allowed only when policy explicitly permits it for that side-effect class: the gate signs canonical `qat-exact-call.execution-statement/1` containing those digests, `challenge`, `view_digest`, `single_use_id`, and `attempt_id`, and binds its digest as `attestation_evidence_digest`; it is labeled **not attestation-attested**.
6. **Atomic consume and dispatch.** In a durable, restart-safe, cross-process store keyed by `single_use_id` and holding `(approval_digest, attempt_id, state)`, compare-and-swap absent/unused → `claimed`; an id already bound to any digest (including a different one) is rejected. Write the in-flight record, then dispatch the exact normalized payload with `idempotency_key`. A failed CAS is `APPROVAL_ALREADY_USED_OR_REVOKED`.
7. **Outcome and reconciliation.** Read back or query the target against `expected_postcondition` embedded in `E`; store `succeeded`, `failed`, or `unknown` plus effect evidence. On timeout, reconcile using the idempotency key/read-back; never re-dispatch under the consumed approval.
8. **Receipt and verification.** The signed receipt carries the proposed `qat-exact-call.binding/1` object (or exact-call fields under a new versioned receipt field) with `attestation_mode` and `attestation_evidence_digest`, plus the EAT binding when `eat_required`. Offline verifiers recompute the signed view/envelope/approval/execution digests, verify intent resolution and mode, and reject a mode downgrade; online gates also check live target, scope/revocation, durable single-use state, and clock policy.

## 7. Verification algorithm and error taxonomy

`verify_ceremony` implements exactly one §5 row over `approval.assertion` and the registry entry; no other assertion kinds are accepted. `sign_local_execution_statement` builds `{"schema":"qat-exact-call.execution-statement/1", envelope_digest, view_digest, approval_digest, target_state_digest, policy_scope_digest, single_use_id, attempt_id, challenge, execution_subject_digest}`, computes its `execution-statement/v1` digest, and signs it with the pinned gate Ed25519 key over `ASCII("qat-exact-call.execution-statement-assertion/v1") || 0x0A || raw32(evidence_d)`; this mode is accepted only when `policy_allows_local_statement(E.side_effect_class)` is true and is always labeled not attestation-attested.

```text
verify_intent(I, E, gate_cfg):
  I_body = I without gate_signature; rec_d = H("qat-exact-call.intent/v1", JCS(I_body))
  require I.schema == "qat-exact-call.intent/1" and I.intent_id == E.intent_id
  require rec_d == E.intent_record_digest and I.gate_id == E.audience.gate_id
  require I.caller == E.caller and I.tool == E.tool and I.operation == E.operation
  require I.arguments_digest == E.arguments_digest and I.target_state_digest == E.target_state_digest
  require I.gate_key_fingerprint == gate_cfg.gate_key_fingerprint
  require ed25519_verify(gate_cfg.gate_key, I.gate_signature,
      "qat-exact-call.intent-assertion/v1\n" || raw32(rec_d)) else fail INTENT_RECORD_INVALID

verify_for_dispatch(raw_envelope, raw_args, approval, intent, *, gate_cfg, now, store, attester):
  E = parse_strict_bytes(raw_envelope)             # raw bytes: no dup keys/NFC/ints/limits
  require E.schema == "qat-exact-call.envelope/1" else fail MALFORMED_ENVELOPE
  env_d = H("qat-exact-call.envelope/v1", JCS(E))
  view_d = H("qat-exact-call.view/v1", JCS({"schema":"qat-exact-call.view-input/1",
             "envelope":E, "arguments":raw_args}))  # E has no view field: non-circular
  if caller_audience(E) != gate_cfg.caller_audience: fail AUDIENCE_OR_CALLER_MISMATCH
  verify_intent(intent, E, gate_cfg)
  if H("qat-exact-call.args/v1", JCS(raw_args)) != E.arguments_digest:
      fail ARGUMENTS_DIGEST_MISMATCH
  typed = adapter_extract(E.tool, raw_args)          # pinned schema; exact outbound bytes
  if typed.target != E.target or typed.recipient != E.recipient
     or typed.amount != E.amount or exceeds(E.limits):
      fail RECIPIENT_AMOUNT_OR_LIMIT_MISMATCH
  stmt = approval.statement
  require stmt.schema == "qat-exact-call.approval-statement/1"
  if stmt.decision != "approved": fail APPROVAL_NOT_APPROVED
  if stmt.envelope_digest != env_d: fail ENVELOPE_DIGEST_MISMATCH
  if stmt.view_digest != view_d: fail APPROVAL_VIEW_MISMATCH
  if stmt.nonce != E.nonce: fail NONCE_MISMATCH
  if stmt.audience != E.audience: fail AUDIENCE_OR_CALLER_MISMATCH   # exact object equality
  if stmt.expires_at != E.expires_at or not (intent.recorded_at <= stmt.decided_at <= now < E.expires_at):
      fail APPROVAL_TIME_INVALID
  reg = pinned_registry_lookup(stmt.credential_id, gate_cfg)
  require reg active and reg.approver_id == stmt.approver_id
      and reg.approver_role == stmt.approver_role
      and reg.approver_key_fingerprint == stmt.approver_key_fingerprint
      and stmt.audience in reg.allowed_audiences
      and E.side_effect_class in reg.allowed_side_effect_classes
      and class_ttl_ceremony_ok(E, stmt) else fail APPROVER_NOT_AUTHORIZED
  appr_d = H("qat-exact-call.approval/v1", JCS(stmt))
  if not verify_ceremony(approval.assertion, stmt, appr_d, reg, gate_cfg):
      fail APPROVAL_SIGNATURE_INVALID              # any stmt field, incl. decided_at, is signed
  if observe_target_digest(E.target, now) != E.target_state_digest: fail TARGET_STATE_MISMATCH
  if live_scope_digest(E, now) != E.policy_scope_digest: fail POLICY_SCOPE_INVALID
  if store.lookup(E.single_use_id) exists: fail APPROVAL_ALREADY_USED_OR_REVOKED
  attempt_id = new_id("att-"); challenge = csprng(32); mode = gate_cfg.attestation_mode
  exec_d = H("qat-exact-call.execution/v1", JCS({"schema":"qat-exact-call.execution-context/1",
      "envelope_digest":env_d, "approval_digest":appr_d, "target_state_digest":E.target_state_digest,
      "policy_scope_digest":E.policy_scope_digest, "single_use_id":E.single_use_id,
      "attempt_id":attempt_id, "attestation_mode":mode}))
  if mode == "eat_required":
      require attester.appraises_pinned(eat_nonce=raw32(challenge), subject_digest=raw32(exec_d), now=now)
      else fail CHALLENGE_OR_ATTESTATION_MISMATCH   # no silent fallback
      evidence_d = "sha256:" + hex(SHA-256(attester.token_bytes))
  else if mode == "local_statement" and policy_allows_local_statement(E.side_effect_class):
      evidence_d = sign_local_execution_statement(exec_d, challenge, E, stmt, view_d, gate_cfg)
  else: fail ATTESTATION_MODE_MISMATCH
  if not store.cas_unused(E.single_use_id, appr_d, attempt_id):
      fail APPROVAL_ALREADY_USED_OR_REVOKED
  return DispatchGrant(env_d, view_d, appr_d, exec_d, challenge, evidence_d, mode, E.idempotency_key, attempt_id)
  # caller writes in-flight record, dispatches exact bytes, checks expected_postcondition, records outcome
```

**Offline/historical verification** requires the signed intent record, envelope, approval statement/assertion, raw arguments (or disclosed openings), receipt/binding, and mode evidence. It recomputes intent/view/envelope/approval/execution digests, checks exact audience/registry/role mapping and signed `decided_at`, re-appraises EAT in `eat_required` using raw 32-byte `eat_nonce` and `subject_digest`, or verifies the gate-signed local statement only when policy explicitly allows `local_statement` (labeled not attestation-attested), and checks digest equality across approval and receipt. Missing intent record makes the exact-call claim incomplete; no *unseen* reuse can be proven absent a signed consumption/transparency record.

| Error code | Trigger / required response |
|---|---|
| `MALFORMED_ENVELOPE` | Schema, raw-byte strict JSON/JCS (duplicate key at any depth, `-0`, non-I-JSON number, trailing bytes), unknown field, non-NFC/post-NFC limit, or size/depth violation; refuse |
| `AUDIENCE_OR_CALLER_MISMATCH` | Gate/server/tenant/RP/caller/session differs or statement audience is not exactly equal to `E.audience`; refuse, never forward |
| `APPROVER_NOT_AUTHORIZED` | Credential missing from pinned registry, revoked/expired, fingerprint/role/audience/class mismatch, policy preauth disallowed, or class TTL/ceremony violated; refuse |
| `APPROVAL_NOT_APPROVED` | Missing statement, wrong statement schema, or signed decision is `denied`; never dispatch |
| `APPROVAL_VIEW_MISMATCH` | Recomputed non-circular `view_digest` (E has no view field) differs from signed `statement.view_digest`; refuse |
| `APPROVAL_SIGNATURE_INVALID` | WebAuthn/COSE assertion fails exact bytes, signature, UP/UV, RP/origin, challenge, or credential checks; any statement change (including `decided_at`) invalidates `approval_digest` |
| `APPROVAL_TIME_INVALID` | Signed `decided_at` before intent record/issue or after `now`, expiry mismatch, `now >= expires_at`, or clock skew outside policy; refuse |
| `ENVELOPE_DIGEST_MISMATCH` | Recomputed canonical envelope differs from the signed approval statement; invalidate |
| `ARGUMENTS_DIGEST_MISMATCH` | Actual normalized outbound arguments differ from `arguments_digest`; invalidate |
| `RECIPIENT_AMOUNT_OR_LIMIT_MISMATCH` | Typed recipient/amount/target disagrees with arguments or exceeds a limit/cap; refuse |
| `TARGET_STATE_MISMATCH` | Live target digest/version/ETag/observation differs from approval; invalidate and require new approval |
| `POLICY_SCOPE_INVALID` | Policy/registry version changed, capability revoked/expired, scope widened/insufficient, per-class TTL exceeded, or digest mismatch; refuse |
| `NONCE_MISMATCH` | Approval nonce or statement-bound challenge differs from envelope/assertion; refuse |
| `APPROVAL_ALREADY_USED_OR_REVOKED` | Durable store has `single_use_id` bound to any approval digest, CAS lost, or revocation entry exists; refuse |
| `INTENT_RECORD_INVALID` | Missing/tampered signed intent record, digest/field mismatch against E, wrong gate key, or record after decision; refuse |
| `CHALLENGE_OR_ATTESTATION_MISMATCH` | `eat_required`: raw32 EAT nonce/subject-digest mismatch, prefixed-vs-raw encoding error, signature/time/measurement failure, or missing tier evidence; refuse with no fallback |
| `ATTESTATION_MODE_MISMATCH` | Missing mode, policy/required mode differs, or `local_statement` attempted where policy disallows it; refuse |
| `IDEMPOTENCY_CONFLICT` | Same idempotency key already bound to different digest/outcome; stop and reconcile |
| `POSTCONDITION_MISMATCH` / `OUTCOME_INDETERMINATE` | Read-back differs from `expected_postcondition` embedded in E or cannot determine dispatch result; mark incident/unknown, no blind retry |

## 8. Replay, single-use, and idempotency semantics

- **Approval consumption is at-most-once dispatch.** The single-use store must be durable, restart-safe, cross-process atomic, keyed by `single_use_id` and storing `(approval_digest, attempt_id, state)`. CAS consumes `unused → claimed` only if the id is absent; an id already bound to any digest (including a different one) is rejected. A crash after `claimed` burns the approval; it is not auto-restored. Recovery may produce evidence that nothing was dispatched, but the old approval is not reused.
- **Idempotency is a separate contract with the target.** `idempotency_key` is stable for one approved call and passed on the outbound request. If the transport retries within the same claimed attempt, the target deduplicates. If the target lacks idempotency, the gate reads back by the typed query; if that is also impossible, the outcome stays `unknown` and requires a new approval/manual remediation.
- **Replay windows.** Approval assertions are valid only inside `[issued_at, expires_at)` with a small explicit clock-skew policy; expired approvals fail even if the target digest still matches. Replay inside the window fails on single-use state or a changed target/policy/challenge. If the single-use store is rolled back, the online gate can be fooled; external anchoring/consumption witnesses are required for cross-host replay resistance, not claimed here.
- **No exactly-once claim.** A lost response after a side effect is inherently ambiguous. The profile promises single-use authorization, stable idempotency keys, and explicit `unknown` outcomes with read-back/reconciliation — not magical exactly-once external effects.

## 9. Privacy

Receipts, transparency entries, and error logs carry domain-separated digests and minimum labels (`single_use_id`, `attempt_id`, side-effect class, decision, error code), not raw arguments, intent/view manifests, free-text purpose, credentials, or full recipient identifiers. Digests are commitments, not encryption: low-entropy values (amounts, small enums, known recipients) are guessable, and `arguments_digest` reveals equality. Do not place secrets in arguments; adapters replace credentials with handles. If hiding is required, use salted per-field commitments with controlled openings and keep raw envelopes/intent records encrypted at rest under a separate retention policy. EAT/CWT bindings are public JSON — never embed secret claims or raw personal data in them.

## 10. Integration points with existing QAT (no invented APIs)

| Existing surface | Current fact | Proposed exact-call relationship |
|---|---|---|
| `qat-oracle` (`qat-oracle.request/1`, `.response/1`) | Signs arbitrary `action` JSON and `action_digest` (`qat-oracle.action/1`); response binds `request_digest` + `action_digest`; TTL checked at respond/status; responses are bearer evidence, not single-use; canonicalizer is not full JCS | Use as the approval ceremony/receipt envelope only with a new versioned profile or dual commitment: `oracle.action_digest` plus `exact_call.envelope_digest`. Do not claim current responses enforce exact-call equality, execution-time expiry, target state, or single use |
| `qat-scope` | Signed capability tokens grant operation + target categories (IP/CIDR/domain/process/binary hash), TTL, revocation | `policy_scope_digest` commits to the evaluated grant/token (id, issuer key, grants, expiry) plus approver-registry snapshot; exact-call approval must be **within** scope and never widens it. Check scope again at dispatch |
| `qat-attest` | Pinned-key COSE_Sign1 EAT/CWT appraisal; exact `eat_nonce`, `measurement`, `subject_digest`, time claims; no replay database; software-testable | In `eat_required` reuse the appraiser with raw 32-byte `eat_nonce = raw32(challenge)` and `subject_digest = raw32(execution_subject_digest)` (EAT CBOR byte strings; JSON appraisal hex without prefix). This proves pinned-key freshness binding, not hardware root or human approval |
| `qat-aegis` receipt | Optional `authorization` is hash-only (`wag-token`/`agent-passport` digest + metadata) and does not validate the artifact; optional `attestation` binds Aegis pre-exec context (`before_root`, `policy_hash`, `operation`, `workspace`); receipt id/ledger proof cover embedded fields | Future signed receipt should carry a new versioned exact-call binding field covered by receipt id/ledger signature, with strict verifier requiring it. Do not overload `authorization.digest` to imply validated approval. If exact-call wraps Aegis, `execution_subject_digest` must commit to the Aegis context digest or be an explicit additional digest |
| Proxy ledger / redacted proofs | Routed calls recorded with argument commitments; redacted proofs are salted commitments, not encryption/ZK | Log `envelope_digest`/`approval_digest`/error code alongside existing decision nodes if implemented; preserve current proof formats by versioning, not silent mutation |

No code, CLI command, schema constant, crate API, or verifier flag described here exists today.

## 11. Non-goals

- Does not prove the user’s natural-language intent, comprehension, competence, sobriety, good faith, or lack of coercion.
- Does not stop a malicious or compromised approver, a coerced approver, key theft, or collusion; it can attribute key use and constrain blast radius.
- Does not protect against a malicious/compromised gate, OS, RNG, clock, or approval UI that signs one envelope while showing another; trusted display/out-of-band checks are separate.
- Does not prevent TOCTOU after the final target read unless the target enforces version/precondition/CAS.
- Does not provide exactly-once external effects, atomicity across gate and target, or recovery from a rollback of the single-use store.
- Does not create hardware-rooted attestation, trusted time, key discovery/revocation, transparency witnesses, or WAG/OAuth/DPoP validation; `local_statement` proves only a gate-key commitment and is never freshness-attested.
- Does not validate policy wisdom/legal authority or cover unproxied tool calls that bypass the gate; coverage statements remain mandatory.
- Does not make SHA-256 collision-resistant beyond its normal assumption, nor hide low-entropy arguments merely by hashing them.

## 12. JSON example (abridged; shared fields/encodings aligned; zero/signature placeholders are illustrative, not a test vector)

```json
{
  "intent_record": {
    "schema": "qat-exact-call.intent/1", "intent_id": "int-0123456789abcdef0123456789abcdef", "gate_id": "gate-prod-01",
    "caller": {"principal_id": "user-1042", "agent_id": "agent-ap-7", "session_id": "sess-2041"},
    "tool": {"server_id": "payments-mcp", "tool_name": "payments.transfer", "tool_version": "1.4.2", "schema_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
    "operation": "payments.transfer", "arguments_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "target_state_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "recorded_at": 1799999985, "gate_key_fingerprint": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "gate_signature": "<base64url-no-pad(ed25519 over intent-assertion/v1 + raw32(intent_record_digest))>"
  },
  "envelope": {
    "schema": "qat-exact-call.envelope/1", "single_use_id": "ec-0123456789abcdef0123456789abcdef",
    "intent_id": "int-0123456789abcdef0123456789abcdef", "intent_record_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "caller": {"principal_id": "user-1042", "agent_id": "agent-ap-7", "session_id": "sess-2041"},
    "audience": {"gate_id": "gate-prod-01", "server_id": "payments-mcp", "tenant_id": "tenant-a", "rp_id": "gate.example", "origin": "https://gate.example"},
    "tool": {"server_id": "payments-mcp", "tool_name": "payments.transfer", "tool_version": "1.4.2", "schema_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
    "operation": "payments.transfer", "side_effect_class": "financial_transfer",
    "arguments_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "target": {"kind": "account", "id": "acct_9f3a", "version": "ledger-991"}, "target_state_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "recipient": {"kind": "account", "value": "acct_2b71", "identity_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
    "amount": {"asset_or_currency": "USD", "minor_units": "125000"}, "limits": {"max_amount_minor": "125000", "max_fee_minor": "250", "max_calls": 1},
    "policy_scope": {"policy_id": "payments-standard", "policy_version": "3", "capability_token_id": "scope-0123456789abcdef0123456789abcdef", "approver_registry_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
    "policy_scope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "expected_postcondition": {"kind": "ledger_entry_present", "query_ref": "invoice:2041", "expected_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
    "nonce": "0123456789abcdef0123456789abcdef", "issued_at": 1800000000, "expires_at": 1800000180,
    "idempotency_key": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
  },
  "approval": {
    "schema": "qat-exact-call.approval/1",
    "statement": {
      "schema": "qat-exact-call.approval-statement/1", "decision": "approved",
      "envelope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "view_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
      "audience": {"gate_id": "gate-prod-01", "server_id": "payments-mcp", "tenant_id": "tenant-a", "rp_id": "gate.example", "origin": "https://gate.example"},
      "approver_id": "ops:payments-approver-3", "approver_role": "payments-approver",
      "approver_key_fingerprint": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "credential_id": "Y3JlZC03",
      "nonce": "0123456789abcdef0123456789abcdef", "expires_at": 1800000180, "decided_at": 1800000042, "auth_method": "webauthn"
    },
    "assertion": {
      "kind": "webauthn.get", "credential_id": "Y3JlZC03",
      "client_data_json_b64url": "<base64url-no-pad: type=webauthn.get, challenge=base64url-no-pad(raw32(approval_digest)), origin=https://gate.example, crossOrigin=false>",
      "authenticator_data_b64url": "<base64url-no-pad: rpIdHash=SHA-256(gate.example), UP=1, UV=1, signCount>",
      "signature_b64url": "<base64url-no-pad: WebAuthn assertion signature over authenticatorData || SHA-256(clientDataJSON)>"
    }
  },
  "binding": {
    "schema": "qat-exact-call.binding/1",
    "envelope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "view_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "approval_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "approver_id": "ops:payments-approver-3", "approver_role": "payments-approver", "approver_key_fingerprint": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "credential_id": "Y3JlZC03", "auth_method": "webauthn",
    "single_use_id": "ec-0123456789abcdef0123456789abcdef", "target_state_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "policy_scope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "idempotency_key": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "attempt_id": "att-0123456789abcdef0123456789abcdef",
    "challenge": "0000000000000000000000000000000000000000000000000000000000000001", "execution_subject_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "attestation_mode": "eat_required", "attestation_evidence_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
  },
  "eat_evidence": {"eat_nonce": "0000000000000000000000000000000000000000000000000000000000000001", "subject_digest": "0000000000000000000000000000000000000000000000000000000000000000"}
}
```

In the example, `client_data_json_b64url` must parse to `{"type":"webauthn.get","challenge":"<base64url-no-pad(raw32(approval_digest))>","origin":"https://gate.example","crossOrigin":false}`; `eat_evidence.eat_nonce` and `subject_digest` are 64-hex JSON renderings of raw 32-byte CBOR byte strings; `challenge` is 64 lowercase hex with no `sha256:` prefix; raw arguments are omitted/private and `view_digest` is computed from `{schema:"qat-exact-call.view-input/1", envelope:E, arguments:raw_args}` with no field from E omitted or added.

## 13. Test vectors and conformance cases (required)

| ID | Case | Expected |
|---|---|---|
| `TV-01` | Key order/whitespace/escape variants plus fixed E+args vector; `view_digest` computed once over `{schema:"qat-exact-call.view-input/1",envelope:E,arguments:raw_args}` with no E field omitted (E has no view field); mutate each human-visible field | Identical canonical bytes/`envelope_digest`; no recursion/fixed-point search; `APPROVAL_VIEW_MISMATCH` |
| `TV-02` | Raw JSON duplicate keys (top-level/nested/NFC-colliding), `-0`, float amount, non-NFC identifier, post-NFC limit, unknown field, oversized document | `MALFORMED_ENVELOPE`; strict raw-byte parser rejects before any map is built |
| `TV-03` | Change amount by one minor unit, swap recipient, alter currency/decimals | `ARGUMENTS_DIGEST_MISMATCH` and/or `RECIPIENT_AMOUNT_OR_LIMIT_MISMATCH` |
| `TV-04` | Same canonical bytes under two domains (envelope vs args vs approval) | Distinct digests; cross-domain signature fails |
| `TV-05` | Forward approval to another gate/tenant/RP/tool version/caller; statement audience omits or changes any `E.audience` field; wrong credential for same RP/origin; wrong role/fingerprint | `AUDIENCE_OR_CALLER_MISMATCH` / `APPROVER_NOT_AUTHORIZED` / `APPROVAL_SIGNATURE_INVALID` |
| `TV-06` | Target version/ETag/observation changes between approval and dispatch | `TARGET_STATE_MISMATCH`; old approval invalid |
| `TV-07` | Capability revoked, expired, narrowed, policy version changed, scope digest mismatched | `POLICY_SCOPE_INVALID` |
| `TV-08` | Mutate signed `decided_at`; decided before intent/issue or in future; `now == expires_at`; clock skew boundary | `APPROVAL_SIGNATURE_INVALID` or `APPROVAL_TIME_INVALID`; only signed value accepted |
| `TV-09` | Replay same approval inside window; concurrent CAS from N workers; replay after crash | One winner; others `APPROVAL_ALREADY_USED_OR_REVOKED`; burnt claim not auto-restored |
| `TV-10` | `eat_required`: raw32 EAT nonce/subject mismatch, prefixed `sha256:` bytes injected, expired/unpinned EAT, missing/wrong mode, local statement substituted | `CHALLENGE_OR_ATTESTATION_MISMATCH` / `ATTESTATION_MODE_MISMATCH`; no fallback; `local_statement` only by explicit policy and labeled unattested |
| `TV-11` | WebAuthn wrong origin/RP ID/UV/challenge/clientDataJSON; COSE wrong tag, alg, protected headers, detached payload; wrong credential under same RP | `APPROVAL_SIGNATURE_INVALID` / `APPROVER_NOT_AUTHORIZED` |
| `TV-12` | Crash after claim, timeout after downstream commit, lost response | No blind retry; `OUTCOME_INDETERMINATE`; read-back with idempotency key |
| `TV-13` | Policy preauthorization used for `financial_transfer` above cap or `privilege_change` | `POLICY_SCOPE_INVALID`, never reported as human approval |
| `TV-14` | Tamper binding fields inside signed receipt; omit binding under strict verification | Receipt id/ledger check fails or strict verifier rejects missing exact-call binding |
| `TV-15` | Disclose raw args matching `arguments_digest`; verify redacted receipt; test guessed low-entropy amount | Disclosure passes; redacted receipt hides nothing beyond digest; privacy note holds |
| `TV-16` | Remove/tamper signed intent record, mismatch caller/tool/args/target/gate key, or `recorded_at > decided_at` | `INTENT_RECORD_INVALID`; no dispatch |
| `TV-17` | Mutate `expected_postcondition` in E; read-back differs from embedded predicate | `ENVELOPE_DIGEST_MISMATCH`/`APPROVAL_VIEW_MISMATCH` or `POSTCONDITION_MISMATCH` |
| `TV-18` | Durable single-use registry: same `single_use_id` bound to another `approval_digest`, restart/cross-process replay, CAS race | Reject wrong digest; one winner; state survives restart; claimed remains burned |

## 14. Rollout steps and required tests before any shipped claim

1. **Specification only (this draft).** Land schemas, threat model, vectors, and the reviewer answer; keep ROADMAP status *Planned · not claimed*; change no existing verifier defaults.
2. **Deterministic library + offline conformance.** Implement strict raw-byte parser/JCS/digest/domain functions and pass RFC 8785 vectors plus `TV-01..05`, `TV-15..18`; test duplicate/NFC-colliding keys, `-0`, non-NFC/post-NFC limits, single-pass non-circular `view_digest`, domain separation, and fuzzing. Exact-call canonicalization must not silently replace `qat-oracle`’s canonicalizer; the non-conforming `qat-approval` prototype’s tests do not count as conformance.
3. **Ceremony verification tests.** Fixed test keys for conforming WebAuthn ES256/EdDSA assertions and COSE tag-18/protected-header signatures; pinned credential→role/fingerprint/audience/class registry, exact audience equality, raw32 vs prefixed encodings, policy preauthorization caps; negative `TV-05`, `TV-11`, `TV-13`.
4. **Gate shadow mode.** Compute envelopes, target/scope digests, and would-be decisions at a real gate without blocking; log only synthetic/approved fields; measure false invalidation and TOCTOU behavior. No production enforcement claim yet.
5. **Online gate enforcement and concurrency.** Integrate signed intent resolution, exact dispatch-payload recomputation, live target read-back, scope/revocation check, signed `decided_at`/view checks, durable restart-safe CAS, explicit attestation mode with no fallback, in-flight record, and raw32 EAT challenge binding; pass `TV-06..10`, `TV-16`, `TV-18`, crash-before/after-dispatch, and clock-skew tests.
6. **Receipt/verifier integration and parity.** Add a new versioned receipt field plus strict opt-in verifier check covered by receipt id/ledger proof; legacy receipts unchanged. Publish independent Python/JS/Go verifier parity against all vectors, fuzz failures, and `TV-14`; preserve signed evidence of every test run.
7. **External review and claim gate.** Before saying “shipped,” complete an external security review, publish residual risks and coverage limits (including gate compromise and collusion), and ship a command, test, or receipt in tree proving the end-to-end path from intent record to approval to single-use dispatch to reconciled receipt. Until then this page remains a design draft.
