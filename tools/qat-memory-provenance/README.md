# qat-memory-provenance — memory-write provenance records + verifier

**Status: experimental Python profile (`qat-memory-provenance/1`); not a
detector, not wired into any memory store yet.**

Agent long-term memory needs governance across Write → Update → Rollback →
Forget: where did this memory come from, which action/observations produced it,
under what policy, how tainted is it, what did it supersede, and can it be
rolled back? This profile records that provenance and verifies chains offline.

**No detector claim.** Trajectory/poisoning detectors were falsified at useful
operating points in the frontier review; this tool does not attempt detection.
It also does **not** claim retrieval completeness: implicit memory injection is
invisible, and `retrieval_observability.logged_tool_call` only says whether the
tool-call surface is logged.

## Record schema (`qat-memory-provenance/1`)

| Field | Meaning |
|---|---|
| `record_id`, `memory_id`, `version` | Record identity (default `memory_id@vN`); version starts at 1 and increments by 1 per memory |
| `parent_digest` | `record_digest` of the previous version; `null` for version 1 |
| `created_at_us` | Recorded timestamp (monotonic per chain, non-decreasing) |
| `operation` | `write` (v1 only) · `update` · `rollback` · `forget` |
| `content_commitment`, `salt_b64`, `content_bytes` | Salted commitment `sha256("qat-memory/content/v1" \n salt \n content)` + 16-byte salt + length; **no raw memory text in the record** (opening check needs the content) |
| `source_class` | Closed vocabulary: `user_input`, `tool_observation`, `model_inference`, `external_document`, `system_policy`, `unknown` |
| `origin_digest` | Digest of the source artifact (not the content itself) |
| `produced_by_action_id`, `observation_ids` | Producing action and observation identifiers |
| `taint_labels` | Labels such as `user_private`, `tool_output`, `untrusted_external` |
| `policy_id`, `policy_digest` | Policy under which the write/update happened |
| `rollback_pointer` | For `rollback`: earlier `record_id` whose commitment/salt/size must be restored; `null` otherwise |
| `retrieval_observability` | `{logged_tool_call: bool, implicit_retrieval_observable: bool}` |
| `record_digest` | `sha256("qat-memory/record/v1" \n JCS(record without digest))` — digest chain link (signing may be attached sidecar; this tool does not sign) |

## Verifier rules (`verify_memory_chain`)

- `record_digest` equals the recomputed digest; `record_id` unique; schema and
  field types valid; closed vocabularies enforced.
- Per memory: version 1 is `write` with `parent_digest: null`; later versions
  increment by exactly 1, `parent_digest` equals the previous record digest,
  `created_at_us` never decreases, and `write` is rejected after version 1.
- `forget` has no content commitment/salt/bytes and no rollback pointer.
- `rollback` must point to an **earlier** record of the same memory with a
  content commitment, and must carry the same commitment, salt and byte length.
- `update` must not carry a rollback pointer.
- Optional `retrieval_events`: unique string `event_id`, existing `memory_id`,
  boolean `logged`. Unlogged events and records with `logged_tool_call: false`
  are collected in `observability` (they do not make the provenance record
  structurally invalid — they are honest observability gaps).
- The report always sets `observability.retrieval_completeness_claimed: false`
  and states it never asserts all retrievals were observed.

## Usage

```powershell
python tools\qat-memory-provenance\memory_provenance.py `
  --records records.json [--events events.json] [--out report.json]
```

Exit code 0 when the chains verify, 1 otherwise. Report schema
`qat-memory.verify-report/1` with per-memory current version/forgotten/commitment,
observability summary and `report_digest`.

## Measured demo (2026-12-28)

`make_record` chain: `mem-pref` v1 write → v2 update → v3 rollback to v1
commitment → v4 forget; `mem-temp` v1 write from `external_document` with
`logged_tool_call: false`. Events: one logged tool-call retrieval, one unlogged
implicit-injection event.

- verification: **valid**, 5 records, 2 memories; `mem-pref` current version 4
  (forgotten), `mem-temp` current version 1
- observability: `logged_tool_call_disabled_record_ids: ["mem-temp@v1"]`;
  events total 2, logged 1, unlogged 1 (`["ev-2"]`); completeness never claimed
- report digest `sha256:45ff7c03440de3a2753b94434c317a08787c34fcfed2d8e8432b8d2154ba47ba`
- raw records/events/report saved in the local evidence dir `memory-evidence/`

## Tests (12, all passing)

```powershell
python -m unittest discover -s tools\qat-memory-provenance\tests -v
```

Covered: valid chain with rollback/forget/observability; content hidden from
record and opening checks (right/wrong content, wrong length, different salt);
tampered field → `memory.record_digest`, recomputed digest → chain link
`memory.parent_digest`; version gap; first-record rules; duplicate
`record_id`; forget shape; rollback pointer/contents; update-with-pointer and
second `write`; timestamps going backwards; bad source class/taint/observations;
duplicate event id, unknown memory event, unlogged event flags; CLI exit codes.
Additional Codex-review regressions: write/update records must carry a
`sha256:<64 lowercase hex>` commitment and canonical base64 salt;
retrieval events whose `memory_id` is a list/object are reported as
`memory.bad_event` instead of raising.

## Honest limits

- Provenance bookkeeping only; no poisoning detection and no attestation that
  stored content is benign.
- Records are digest-chained, **not signed** (a signer may sign `record_digest`).
- Salted commitment with the salt stored beside it prevents casual disclosure
  and rainbow tables; it is not encryption and not a privacy guarantee for
  low-entropy secrets.
- Implicit retrieval is unobservable; retrieval completeness is never claimed.
- Not integrated with any memory store or the QAT gateway yet.
