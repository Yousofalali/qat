# qat-remote-effect (experimental, local mock only)

**Status: experimental bounded subset. Local loopback mock only. Not a production remote proof.**

This folder is a runnable test fixture for a small slice of the design in
[`docs/REMOTE_EFFECT_EVIDENCE.md`](../../docs/REMOTE_EFFECT_EVIDENCE.md). It uses
Python 3.12 standard library only (including `http.server.ThreadingHTTPServer`
for the mock surface). It refuses non-loopback base URLs, so it makes no
external network calls.

It does **not** implement the full remote-effect profile, does **not** claim
C1-C15 conformance, and is **not** wired into Aegis receipts, signing, or the
rest of QAT. The design document remains a proposal; this tool is an isolated
experimental evidence adapter for one bounded mock surface.

## What works

- **Bounded action envelope**: one immutable envelope for `mock_object` /
  `object.put`, with plain payload digest (`sha-256` over compact, sorted-key
  UTF-8 JSON) and a domain-separated `envelope_digest`.
- **Stable idempotency key**: derived by default from
  `tenant_ref + account_ref + surface + operation + target + payload_digest`,
  or supplied explicitly within `[A-Za-z0-9._:-]{8,128}`. The key is bound to
  the payload digest and request fingerprint in local storage, the envelope,
  the single-use approval, the in-flight record, and the mock receiver's
  idempotency table.
- **Pre-state observation**: fresh independent `GET /observer/state` before
  the in-flight record. Expected content must not already exist
  (`must_be_false_before`); if it does, the adapter refuses locally without
  sending. The pre-state sequence is sent as `X-QAT-Expected-Sequence` and the
  mock enforces it.
- **Pre-dispatch in-flight record**: a hash-chained, `fsync`-backed local ledger
  plus an atomically replaced action snapshot are written **before** the HTTP
  `POST` is sent.
- **Single-use approval**: local approval record bound to `action_id` and the
  exact `envelope_digest`, with expiry and a single-use flag. It is consumed
  at the dispatch boundary before send, so it stays spent after timeout or
  crash-after-send. A fresh approval is required for any later explicit retry.
- **Dispatch receipt proves attempt only**: HTTP status/body digest is recorded
  with `proves: "attempt_only"`; `2xx` is never treated as `done`.
- **Independent read-back**: each observation is a separate HTTP `GET` on a
  new connection, with a fresh nonce and observation id. The adapter checks
  nonce echo, timestamp freshness, target binding, per-key monotonic sequence
  advance, and replay cache, then requires the **server-generated causal
  anchor/id plus action/idempotency bindings** to appear in the observed state
  before classifying `done/satisfied`.
- **Unattributed effect label**: if matching content is observed without this
  dispatch's server-generated causal anchor/id (for example a concurrent
  writer wrote identical content), the result is `outcome: "unknown"`,
  `postcondition_result: "indeterminate"`, `label:
  "effect_observed_unattributed"` - never `done`.
- **Stale / replayed observation rejection**: wrong or reused nonce/id,
  timestamps before dispatch, expired timestamps, and non-advancing sequence
  are rejected as `observation_rejected` / `unknown` (not `done`).
- **Receiver-side idempotency**: a duplicate `POST` with the same key and same
  request fingerprint returns the original effect with `deduplicated: true`
  and does not write again. The same key with a different payload digest gets
  HTTP 409 `idempotency_key_payload_conflict`, naming `mismatched:
  "payload_digest"` and both digests; the adapter confirms unchanged state
  with independent read-back and classifies `refused/unchanged`.
- **Reconciliation without blind retry**: `reconcile` issues only
  `GET /v1/effects/by-key/<key>` plus a fresh independent observer `GET`; it
  never sends `POST /v1/effects`. While a prior attempt is in-flight, pending
  reconciliation, or unknown, `dispatch` raises `reconcile_required`.
  `retry` first validates a fresh approval and reconciles any ambiguous
  outcome; it only sends after reconciliation establishes
  `failed/unchanged`, and returns the original effect without a second POST
  when reconciliation already proves `done`.

### Outcomes and labels

The two-axis outcome model follows the design draft:

| `outcome` | `postcondition_result` | Produced when |
|---|---|---|
| `done` | `satisfied` | Fresh independent read shows expected content, the server-generated causal anchor/id for this dispatch, matching action/key, and advanced sequence. `freshness_basis: "provider_echo"` is mandatory. |
| `refused` | `unchanged` | Local policy pre-check (e.g. predicate already true), or a surface 4xx refusal confirmed unchanged by fresh read. |
| `failed` | `unchanged` | Attempt was made; fresh read shows target equal to pre-state and predicate false. |
| `failed` | `divergent` | Target changed from pre-state but does not satisfy expected content. |
| `unknown` | `indeterminate` | Timeout, transport/5xx ambiguity, rejected/stale observation, unresolved lookup failure, or matching content without attributable causal anchor. |

Matching content without the dispatch's causal anchor carries the explicit
label `effect_observed_unattributed` while remaining `unknown/indeterminate`,
consistent with the design draft's C14 and outcome model.

## Files

| Path | Role |
|---|---|
| `remote_effect.py` | Runnable script entry point. |
| `qat_remote_effect/canonical.py` | Canonical JSON, digests, envelope, dispatch headers/body, loopback URL validation. |
| `qat_remote_effect/store.py` | Durable ledger, action snapshots, bindings, approvals, errors. |
| `qat_remote_effect/transport.py` | `http.client` loopback transport; fresh connection per request. |
| `qat_remote_effect/verifier.py` | Pure freshness gate, replay/sequence checks, outcome classifier. |
| `qat_remote_effect/adapter.py` | Pre-state -> approval consume -> in-flight -> send -> observe -> reconcile/retry state machine. |
| `qat_remote_effect/mock_surface.py` | In-memory loopback mock HTTP surface (`http.server`) with test-only fault injection hooks. |
| `qat_remote_effect/cli.py` | CLI commands and JSON output. |
| `tests/test_core.py` | Canonicalization, key/envelope binding, loopback guard, ledger tamper detection, approval rules, local key conflict. |
| `tests/test_verifier.py` | Freshness, replay, stale timestamp/sequence, attribution, failed/unchanged/divergent classification. |
| `tests/test_adapter.py` | Real loopback HTTP integration tests: in-flight ordering, crash-after-send, timeout, retry, duplicate/conflict, concurrent writers, stale observation. |
| `tests/test_cli.py` | Subprocess CLI end-to-end, timeout/reconcile exit codes, conflict exit code, mock-server CLI loopback check. |

## Exact commands

Run from the repository root on Windows (Python 3.12):

```powershell
cd <local path>
python -m unittest discover -s tools\qat-remote-effect\tests -v
```

Last verified result: **32 tests ran, 32 passed, 0 failed, 0 errors, 0 skipped**
(`OK`; about 5 seconds on Python 3.12.10). Breakdown: 6 core tests, 8 verifier
tests, 14 adapter integration tests, 4 CLI tests.

Useful focused runs:

```powershell
python -m unittest discover -s tools\qat-remote-effect\tests -p "test_adapter.py" -v
python -m unittest discover -s tools\qat-remote-effect\tests -p "test_cli.py" -v
```

### Manual local demo

Terminal 1 (loopback mock only; stop with Ctrl+C):

```powershell
cd <local path>
python tools\qat-remote-effect\remote_effect.py mock-server --port 8765
```

Terminal 2 (PowerShell; copies exact ids from JSON output):

```powershell
cd <local path>
$state = "$env:TEMP\qat-remote-effect-demo"
$request = "$env:TEMP\qat-remote-effect-request.json"
@{
  base_url = "http://127.0.0.1:8765"
  account_ref = "acct_fixture"
  tenant_ref = "tenant_fixture"
  target = @{ namespace = "fixture"; key = "item-001" }
  payload = @{ message = "hello" }
} | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 $request

$prep = python tools\qat-remote-effect\remote_effect.py prepare --state-dir $state --request $request | ConvertFrom-Json
$appr = python tools\qat-remote-effect\remote_effect.py approve --state-dir $state --action-id $prep.action_id --ttl-seconds 300 | ConvertFrom-Json
python tools\qat-remote-effect\remote_effect.py dispatch --state-dir $state --action-id $prep.action_id --approval-id $appr.approval_id
python tools\qat-remote-effect\remote_effect.py status --state-dir $state --action-id $prep.action_id
```

Expected dispatch fields include:

```json
{
  "outcome": "done",
  "postcondition_result": "satisfied",
  "label": "effect_attributed",
  "freshness_basis": "provider_echo",
  "status": "done"
}
```

Reconcile or explicit retry commands (use a fresh approval id for `retry`):

```powershell
python tools\qat-remote-effect\remote_effect.py reconcile --state-dir $state --action-id $prep.action_id
$newApproval = python tools\qat-remote-effect\remote_effect.py approve --state-dir $state --action-id $prep.action_id | ConvertFrom-Json
python tools\qat-remote-effect\remote_effect.py retry --state-dir $state --action-id $prep.action_id --approval-id $newApproval.approval_id
```

For manual testing, use a fresh state directory and fresh mock server per run.
The mock server's state is in-memory; restarting it clears effects and its
idempotency table.

## CLI reference

| Command | Key arguments | Behavior |
|---|---|---|
| `mock-server` | `--host 127.0.0.1 --port 8765 [--port-file PATH]` | Loopback-only mock. `--port 0` picks a free port and optionally writes it to `--port-file`. |
| `prepare` | `--state-dir DIR --request FILE` | Request fields: `base_url`, `account_ref`, `tenant_ref`, `target {namespace,key}`, `payload`; optional `action_id`, `idempotency_key`. Creates action + local binding. |
| `approve` | `--state-dir DIR --action-id ACT [--ttl-seconds 300] [--approver NAME]` | Creates exact-envelope, single-use approval. |
| `dispatch` | `--state-dir DIR --action-id ACT --approval-id APR [--timeout 2]` | Allowed only from `prepared`. Consumes approval, persists in-flight, sends, reads back, classifies. |
| `reconcile` | `--state-dir DIR --action-id ACT [--timeout 2]` | Queries surface by idempotency key and independent observer; never POSTs. |
| `retry` | `--state-dir DIR --action-id ACT --approval-id FRESH_APR [--timeout 2]` | Validates fresh approval, reconciles ambiguous actions, dispatches only after reconciled `failed/unchanged`. |
| `status` | `--state-dir DIR --action-id ACT` | Prints stored snapshot summary. |

Exit codes: `0` command completed (always inspect `outcome` in JSON), `2`
invalid input/request, `3` local idempotency key/payload conflict, `4`
approval/state/store-integrity error, `5` `reconcile_required` (blind dispatch
blocked).

## State machine

| Stored status | `dispatch` | `reconcile` | `retry` with fresh approval |
|---|---|---|---|
| `prepared` | Allowed after approval check | Error (`nothing to reconcile`) | Allowed (acts as first dispatch) |
| `in_flight` | `reconcile_required` | Lookup + observer; no POST | Reconcile first; POST only if reconciled `failed/unchanged` |
| `unknown_pending_reconcile` | `reconcile_required` | Lookup + observer; no POST | Reconcile first; returns original effect if `done`; blocks unless `failed/unchanged` |
| `unknown` (e.g. unattributed) | Error; use `reconcile`/`retry` | Allowed again | Reconcile first; blocks retry unless reconciled `failed/unchanged` |
| `done` | Error | Returns stored result | Returns stored original effect; no POST, fresh approval not consumed |
| `failed/unchanged` | Error | Returns stored result | Allowed; increments attempt, same `action_id`/key/digest, new approval consumed |
| `failed/divergent` or `refused` | Error | Returns stored result | Blocked; prepare a new action |

## Test evidence map

The 32 tests cover:

- `test_in_flight_persisted_before_send_and_happy_path_done`: at the HTTP send
  boundary, a spy transport reads the on-disk snapshot + ledger and sees the
  consumed approval and `in_flight` event already persisted; routes are
  `observer -> dispatch -> observer`.
- `test_crash_after_send_reconciles_done_without_blind_retry`: an actual HTTP
  POST commits, then a `BaseException` simulates a crash before the receipt is
  persisted. State stays `in_flight` with no receipt; a second `dispatch`
  raises `reconcile_required`; a new adapter instance reconciles via lookup +
  observer to `done` with only one effect and one POST; the spent approval
  cannot be reused.
- `test_timeout_after_commit_returns_unknown_then_reconcile_done` and
  `test_cli_timeout_unknown_then_reconcile_and_blocked_dispatch`: the mock
  commits then sleeps past the client timeout. Dispatch returns
  `unknown`/`indeterminate`, `dispatch_timeout_unknown`,
  `status: unknown_pending_reconcile`; no second POST is allowed; reconcile
  issues lookup + observer GET and reaches `done/satisfied`.
- `test_retry_after_timeout_reconciles_to_original_effect_without_second_post`
  and `test_duplicate_same_key_and_digest_returns_original_effect`: explicit
  retry after timeout reconciles the original effect with zero extra POSTs;
  direct duplicate POSTs with the same key/digest return the original
  `effect_id`/`causal_anchor` with `deduplicated: true` and effect count 1.
- `test_same_key_different_digest_refused_local_and_remote`: local `prepare`
  rejects the conflict with `mismatched: "payload_digest"` and both digests;
  a separate mediator using the same key with a different digest receives
  HTTP 409 and reconciles via read-back to `refused/unchanged` with the
  mismatched digest named; the original effect remains untouched.
- `test_concurrent_writer_identical_content_without_anchor_is_unattributed`
  and `test_post_commit_identical_overwrite_is_unattributed`: identical
  content written by another actor, with no anchor from this dispatch or a
  different anchor, is `unknown`/`indeterminate` with label
  `effect_observed_unattributed`, never `done`.
- `test_stale_cached_post_observation_rejected_then_reconcile_done`,
  `test_stale_timestamp_and_pre_dispatch_observation_rejected`,
  `test_reused_nonce_and_observation_id_rejected`, and
  `test_sequence_not_advanced_rejected`: cached pre-state observation returned
  after dispatch is rejected; stale timestamps, wrong/reused nonces and ids,
  and non-advancing sequence cannot reach `done`. A subsequent fresh reconcile
  succeeds.
- `test_expired_and_tampered_approvals_rejected_before_send`,
  `test_approval_exact_binding_expiry_and_single_use`, and
  `test_failed_unchanged_then_explicit_retry_same_key_digest_succeeds_once`:
  approval expiry, envelope-digest mismatch, single-use consumption, and
  post-reconcile explicit retry behavior.
- Outcome matrix tests: happy-path `done/satisfied`,
  `predicate_already_true_before_dispatch` and server 409 `refused/unchanged`,
  `reconciled_no_effect_unchanged` `failed/unchanged`,
  `effect_divergent` / `reconciled_effect_divergent` `failed/divergent`,
  timeout / unattributed / rejected observation `unknown/indeterminate`.
- CLI and mock tests: real subprocess CLI workflow, timeout exit-code flow,
  conflict exit code, and `mock-server` refusing non-loopback bind addresses.

## Honest limits (local mock only - not production remote proof)

- **No real remote surface.** The only HTTP surface is an in-memory loopback
  mock built on `http.server`; there is no external network, TLS, auth,
  provider API, or real remote state. No claim here proves behavior of any
  production provider.
- **Not the full profile and not Aegis-integrated.** Only one bounded surface
  and operation (`mock_object` / `object.put`) with plain payload digest.
  There is no salted commitment/privacy mode, redaction, selective disclosure,
  multi-effect aggregation, split-view detection, counterparty receipt,
  signed observer registry, TSA/witness/external anchoring, or Aegis receipt
  binding.
- **Simulated observer independence only.** Read-back uses a separate HTTP
  route, connection, observer header, and fresh nonce in the same mock
  process and host clock. That demonstrates the protocol shape, not an
  independent trust domain, principal, or organisation. `freshness_basis:
  "provider_echo"` describes mock echo semantics only; no TSA exists.
- **Mock durability is zero.** Restarting the mock clears its idempotency
  table, target states, and history. Reconciliation "not found" is only as
  authoritative as the mock's in-memory table. Real exactly-once is not
  claimed; provider idempotency windows/expiry are not modelled.
- **Local state is a bounded single-mediator fixture.** The ledger is
  hash-chained and `fsync`ed, and snapshots/approvals are atomically replaced,
  but it is not externally signed or witnessed; truncation/rollback by the
  local host is not prevented. Locking is in-process/per-state-dir shared,
  not multi-process or network-filesystem safe. Single-mediator assumptions
  apply.
- **Approvals are local test records, not a signed human-approval ceremony.**
  Exact `action_id` + `envelope_digest` binding, expiry, and single-use
  consumption are enforced by this adapter's local store; there is no
  WebAuthn/signature/UI approval validation.
- **Raw payload is stored locally in the action snapshot.** This fixture does
  not minimize or encrypt local evidence data; do not use real secrets or
  sensitive payloads.
- **Canonicalization is stdlib-specific.** Sorted-key compact UTF-8 JSON with
  `allow_nan=False`; it is not RFC 8785/JCS and does not claim cross-language
  float canonicalization equivalence.
- **Bounded retry policy.** `retry` is allowed only after a fresh independent
  read confirms `failed/unchanged`; `refused`, `failed/divergent`, and all
  `unknown` outcomes block it. A timeout or crash does not establish
  at-most-once by itself; the mock's receiver-side key check and lookup do
  within its in-memory lifetime. Logical retries must keep the same
  `action_id`, envelope digest, key, and payload digest; a different action
  id is not claimed as `done` from a deduplicated response.
