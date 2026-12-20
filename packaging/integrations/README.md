# QAT framework adapters

**Thin adapters, optional dependencies. The core remains the `qat` CLI.** These modules only forward events or one policy question to QAT, or write local JSONL telemetry. They do not reimplement policy, signing, or proof verification, and a JSONL log is **not** a signed `.qat-proof`.

These are source files, not a published package. Vendor the files you need, including `qat_proof.py`, or add this directory to `PYTHONPATH`. Python **>= 3.9**, standard library only; LangChain/LangGraph, the OpenAI Agents SDK, and CrewAI are optional and import cleanly when absent.

Pass `proof_out=` or set `QAT_PROOF_OUT` to write signed ledger records. Each recorded event then runs `qat ledger append`. `seal()` runs `qat replay --proof` and `qat proof verify`. A missing `qat` binary fails that signed path. Without `proof_out`, the adapters still write unsigned JSONL only.

| File | What it does | Optional framework dependency |
| --- | --- | --- |
| `langgraph_qat.py` | `QatFlightCallbackHandler`: `on_tool_start` / `on_tool_end` JSONL events, optional best-effort `qat ledger append` mirror | LangChain callback base is imported under `try/except`; pure-Python fallback exists |
| `openai_agents_qat.py` | `with_qat_guard(fn)` / `@QatGuard(...)`: asks `qat brain decide` before a synchronous tool runs | None; works with the Agents SDK's `@function_tool` |
| `crewai_qat.py` | `QatCrewCallback` for `step_callback` / `task_callback`; `with_qat_crew_callback` wraps an existing callback | CrewAI is never imported; callbacks work through its public callable contract |

## LangGraph / LangChain

```python
from langgraph_qat import QatFlightCallbackHandler
handler = QatFlightCallbackHandler()  # QAT_EVENTS_FILE or .state/events.jsonl
result = graph.invoke(inputs, config={"callbacks": [handler]})
# tool_start / tool_end JSONL records are written as tools run
# optional: QatFlightCallbackHandler(mirror_ledger=True)
```

Pass it in `config={"callbacks": [handler]}` (LangGraph) or as a LangChain callback handler. Each record includes `event`, `tool`, `run_id`, timestamps, an event id, and SHA-256 + byte counts for input/output. Raw payloads are **not** stored unless `include_payloads=True` or `QAT_EVENTS_INCLUDE_PAYLOADS=1` (truncated previews). This is observability, not blocking; use `qat proxy` for a gate. With `mirror_ledger=True` (or `QAT_MIRROR_LEDGER=1`), a failed mirror never blocks the agent; inspect `handler.mirror_errors`.

## OpenAI Agents SDK

```python
from agents import function_tool
from openai_agents_qat import with_qat_guard
@function_tool
@with_qat_guard(action="recon", target="127.0.0.1", scope={"allowed_operations": ["recon"], "allowed_cidrs": ["127.0.0.1/32"]})
def lookup_host(host: str) -> str: return "ok"
```

Keep `@with_qat_guard` **below** `@function_tool` so the SDK sees the preserved signature. The guard submits one request to `qat brain decide --input -`; only `allow` runs the tool. `deny` and `review` raise `QatPolicyDenied` (set `allow_review=True` to permit `review`). Missing/unusable `qat` raises `QatGuardError` and never runs the tool (fail closed). Sync functions only.

The static `target`/`scope` applies to every call. For per-call requests, pass `request_factory=lambda *args, **kwargs: {...}` returning a `qat-brain` request (for example, one whose target comes from an argument). The adapter does not inspect arguments itself and is not a sandbox. `evidence="observed"` and `risk="low"` are caller-asserted defaults; T0 needs both for `allow`. Pass `qat_cmd=[...]` or set `QAT_BIN` to choose the binary.

## CrewAI

```python
from crewai_qat import QatCrewCallback
callback = QatCrewCallback()
crew = Crew(agents=agents, tasks=tasks,
            step_callback=callback.step, task_callback=callback.task)
```

`step` records `crew_step`; `task` records `crew_task`; calling the instance directly records a step. Wrap an existing callback with `@with_qat_crew_callback(kind="step")` or `with_qat_crew_callback(fn, kind="task")`; the original callback still runs and its return value is preserved. This adapter targets CrewAI's step/task callback contract, so it records completed steps, not per-tool start/end events, and does not block actions.

## Event log and environment

| Variable | Default | Effect |
| --- | --- | --- |
| `QAT_EVENTS_FILE` | `.state/events.jsonl` | JSONL destination for all three adapters |
| `QAT_EVENTS_INCLUDE_PAYLOADS` | off | `1` adds truncated input/output/callback previews to events |
| `QAT_MIRROR_LEDGER` | off | `1` makes the LangGraph handler mirror events via `qat ledger append` |
| `QAT_BIN` | `qat` on `PATH` | Binary used by the guard and by the optional mirror |

## Signed evidence path

The adapters are glue; signed evidence is still produced and checked by the CLI:

```bash
qat proxy --auto-scope --workspace . --proof-out session.qat-proof -- <mcp-server-cmd>
qat proof verify session.qat-proof --public-key <64-hex>
qat dossier --proof session.qat-proof --public-key <64-hex> --out incident.html
```

## GitHub Action

```yaml
- uses: Yousofalali/qat@v2.4.0
  with:
    command: audit   # verify (default) | audit = verify + HTML dossier
    proof: dist/session.qat-proof
    public-key: <64-hex ledger public key>
```

The root `action.yml` resolves `QAT_BIN` first, otherwise downloads the official `qat-v<version>-linux-x64.tar.gz` from GitHub Releases (default `v2.4.0`, which accepts `proof verify --public-key`). It verifies the release `SHA256SUMS.txt` and the in-archive `SHA256SUMS.txt` before caching. It then runs `qat proof verify --public-key`. `audit` runs `qat dossier --public-key` when that flag exists, and otherwise runs `qat dossier` only after the pinned verify has already passed. A missing pin is a failed check. Tags older than v2.0.0 are refused. See the comments and inputs in [`../../action.yml`](../../action.yml).

## Tests

```bash
python packaging/integrations/test_integrations.py
python -m py_compile packaging/integrations/*.py
```

No pytest, optional frameworks, or `qat` binary is required: the tests use a fake qat subprocess and temporary event files.
