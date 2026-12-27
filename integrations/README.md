# QAT Aegis integrations for agent builders

This directory makes `qat aegis run` usable from real agent code: a tested
zero-dependency Python guard, framework adaptation patterns, runnable examples
and packaging metadata. The signed `qat` binary remains the only component
that snapshots, confines, rules, commits, signs or verifies. Nothing here is
published to PyPI/npm and no upstream PRs have been opened.

> **Honest boundary.** The guard is process-level interception for actions you
> route through it. It is not syscall interception and it does not instrument
> arbitrary Python/Node functions. A blocked action is never applied; the real
> workspace is untouched by default (trial) and only changed with
> `commit=True` when qat's policy verdict is ALLOW.

See [`../docs/INTEGRATIONS.md`](../docs/INTEGRATIONS.md) for architecture,
quick starts, API, proof model, limits, threat model and distribution next
steps. Upstream PR candidates and rules are in
[`../docs/launch/INTEGRATION_PRS.md`](../docs/launch/INTEGRATION_PRS.md).

## What is genuinely tested

Tested on Windows x64 against the real debug `qat.exe` (AppContainer backend)
in this checkout:

| Component | Path | Status |
| --- | --- | --- |
| Python guard core | [`python/qat_aegis_guard.py`](python/qat_aegis_guard.py) | **Tested**: 12 tests, real `qat aegis run` / `verify` transactions |
| Python framework handler cores + generic dispatcher | [`python/qat_aegis_frameworks/`](python/qat_aegis_frameworks) | **Tested core**: 4 tests; each adapter's handler runs the sample tool through real qat; dispatcher routes/blocks/commits |
| Framework wiring (LangGraph, CrewAI, OpenAI Agents SDK, Claude Agent SDK, MCP) | [`python/qat_aegis_frameworks/`](python/qat_aegis_frameworks) | **Sample only**: imports were not executed against the external frameworks because those packages are not installed on the build host |
| Node client (`verify`, `compose`, guard) | [`../sdks/node/qat-aegis.mjs`](../sdks/node/qat-aegis.mjs) | **Tested**: 8 tests, real `qat aegis verify` / `compose` / `run` |
| Runnable quickstart + fixtures | [`examples/quickstart.py`](examples/quickstart.py) | **Runnable**: 5 real transactions; passes |
| Claude Code evidence plugin (root `qat` plugin hooks) | [`claude-code/`](claude-code), [`../scripts/qat_evidence.py`](../scripts/qat_evidence.py), [`../hooks/hooks.json`](../hooks/hooks.json) | **Tested**: 23 tests, real `qat ledger append` / `replay --proof` / `proof verify` / `ledger verify`; retried hook deliveries with the same `tool_use_id` are recorded once; hooks are run as subprocesses with a throwaway `QAT_HOME`; not executed inside a live Claude Code session |
| Python packaging metadata | [`python/pyproject.toml`](python/pyproject.toml) | **Not built or published**; `setuptools` is not installed on the preview host, so no wheel was produced |
| Node package metadata | [`../sdks/node/package.json`](../sdks/node/package.json) | **Not published**; `"private": true`; working name |

Not part of this work and left unchanged: `sdks/python/`,
`.github/actions/qat-aegis-verify/`, `packaging/integrations/`, the root
`action.yml`, and all core crates.

The `claude-code/` directory is a separate, non-Aegis integration: tests for
the root Claude Code plugin's signed evidence hooks. See
[`../docs/CLAUDE_CODE_EVIDENCE_PLUGIN.md`](../docs/CLAUDE_CODE_EVIDENCE_PLUGIN.md)
for the hook formats, deny policy, offline verification and trust limits.

## Layout

```text
integrations/
  README.md                              this page
  python/
    qat_aegis_guard.py                   zero-dependency Python guard
    pyproject.toml                       local packaging metadata (unpublished)
    README.md                            Python API + install options
    tests/test_guard.py                  12 real-binary guard tests
    tests/test_adapters.py               4 adapter/dispatcher tests
    qat_aegis_frameworks/
      common.py                          shared handler helpers (tested)
      langgraph_tool_node.py             LangGraph tool node (wiring sample)
      crewai_tool.py                     CrewAI tool (wiring sample)
      openai_agents_tool.py              OpenAI Agents SDK function tool (wiring sample)
      claude_agent_sdk_adapter.py        Claude Agent SDK in-process MCP tool + PreToolUse hook (wiring sample)
      mcp_server_tool.py                 MCP Python SDK server tool (wiring sample)
      generic_dispatcher.py              framework-agnostic dispatcher (tested)
  examples/
    quickstart.py                        runnable five-transaction demo
    fixtures/workspace/                  harmless sample workspace (Python + Node tool scripts)
    policies/observable-env.json         deliberate policy that copies and denies .env
  claude-code/
    tests/test_qat_evidence.py           Claude Code evidence hook tests (real qat, throwaway QAT_HOME)
sdks/node/
  qat-aegis.mjs                          zero-dependency Node client
  test_qat_aegis.mjs                     8 real-binary tests
  package.json                           unpublished metadata (private)
  README.md                              Node API + AppContainer note
```

## Quick start

```powershell
# 1. Build qat (once) and run the end-to-end demo on a throwaway workspace copy.
cargo build -p qat-cli --bin qat
python integrations/examples/quickstart.py --out dist\aegis-guard-demo

# 2. Python guard tests (16 tests) and Node client tests (8 tests).
python -m unittest discover -s integrations/python/tests -v
node --test sdks/node/test_qat_aegis.mjs
```

The quickstart copies [`examples/fixtures/workspace`](examples/fixtures/workspace)
and performs: allowed dry run, blocked `Cargo.toml` write, explicit commit,
default-policy `.env` write (discarded and unobserved), and a `.env` write
under [`examples/policies/observable-env.json`](examples/policies/observable-env.json)
(blocked with `denied_path`). It prints the bundle and proof paths and
independently verifies each bundle with `qat aegis verify`.

## Using the Python guard

```python
import sys
sys.path.insert(0, "integrations/python")  # or: pip install -e integrations/python (local)
from qat_aegis_guard import guard_tool

result = guard_tool(
    "write_doc",
    lambda ctx: ctx.python("scripts/write_doc.py", "docs/release-notes.md", "text"),
    workspace="path/to/workspace",
    # commit=False (default): trial only; real workspace untouched
)
print(result.summary())
```

`fn` is a **trial action builder**: it runs in your process and returns the
command to execute (`ToolAction`, argv sequence, or shell string via
`ctx.shell`). qat executes that command in the confined trial copy. This is
not `@guard`-style instrumentation of arbitrary Python functions.

The `qat_aegis_frameworks` modules show how to attach that handler to a
LangGraph `ToolNode`, a CrewAI `@tool`, an OpenAI Agents SDK `@function_tool`,
a Claude Agent SDK in-process MCP tool with a `PreToolUse` hook, and an MCP
Python SDK `MCPServer` tool. Their handler cores are tested; the framework
wiring is labelled sample-only. [`generic_dispatcher.py`](python/qat_aegis_frameworks/generic_dispatcher.py)
is fully runnable without any framework.

## Relation to existing QAT pieces

| Existing piece | Relation to this directory |
| --- | --- |
| [`sdks/python/qat_aegis.py`](../sdks/python/qat_aegis.py) | Thin Python client for `demo`/`verify`/`compose`/`run`. The guard is a higher-level, standalone action wrapper with the same JSON contract; it does not modify or depend on the SDK. Use the SDK for direct `verify`/`compose` calls and the guard for tool interception. |
| [`sdks/node/qat-aegis.mjs`](../sdks/node/qat-aegis.mjs) | Node equivalent of the guard plus `verify`/`compose`; aligned to the same CLI JSON. |
| [`packaging/integrations/`](../packaging/integrations/) | Older, separate adapter suite (LangGraph callbacks, CrewAI callbacks, `qat brain decide` guard) that records JSONL/ledger events and asks a pre-action policy question. This directory is about **Aegis effect transactions** (`qat aegis run`) and does not replace or alter it. |
| [`.github/actions/qat-aegis-verify`](../.github/actions/qat-aegis-verify/action.yml) | Existing composite GitHub Action that builds `qat` from a checkout and verifies a bundle in CI. It complements the guard: run a guarded action, upload the bundle, verify it in CI. Not modified or published to the Marketplace. |
| Root [`action.yml`](../action.yml) | Existing `QAT Proof Verify` composite action for `.qat-proof` Sijill proofs (verify/audit). It does not verify `.aegis.json` bundles; the Aegis verifier path is the local composite action and the CLI. |
| [`docs/INTEGRATIONS.md`](../docs/INTEGRATIONS.md) | The authoritative integration guide, now including this work. |

## Supply-chain / ecosystem notes

- **No secrets** are embedded. Fixture `.env` contains `DEMO_ONLY=not-a-real-secret`.
  Tests use temporary directories and do not touch the real workspace.
- **Zero runtime dependencies** for both guards (Python standard library; Node
  built-ins only). Framework packages are imported lazily only inside the
  sample wiring factories.
- **Fail closed**: missing/invalid qat, unparseable JSON or unexpected exit
  codes raise typed errors; a policy block or failed commit is returned with
  `ok=False` and never treated as success.
- **Distribution**: local `PYTHONPATH` or editable install works today. PyPI,
  npm, GitHub Action Marketplace, and framework upstream packages are **not
  published**. See the distribution plan and blockers in
  [`../docs/INTEGRATIONS.md`](../docs/INTEGRATIONS.md#10-distribution-next-steps).

## Tests and reproducibility

```powershell
# Python guard: 12 tests (real qat.exe, Windows x64)
python -m unittest discover -s integrations/python/tests -p "test_guard.py" -v

# Python adapters/dispatcher: 4 tests (real qat.exe)
python -m unittest discover -s integrations/python/tests -p "test_adapters.py" -v

# Node client: 8 tests (real qat.exe)
node --test sdks/node/test_qat_aegis.mjs

# Claude Code evidence plugin: hook subprocesses through the real qat ledger/proof path
python -m unittest discover -s integrations/claude-code/tests -v

# Runnable quickstart: 5 real transactions
python integrations/examples/quickstart.py
```

If `qat` cannot be found, tests skip with the reason. If the host has no Aegis
OS confinement backend, the classes skip instead of claiming a pass. The
preview was exercised on Windows x64 only; POSIX code paths were not run on
the build host because the preview ships Windows x64 binaries.
