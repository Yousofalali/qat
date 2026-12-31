# qat-aegis-guard

Zero-dependency Python guard that routes a tool action through the real
`qat aegis run` CLI and returns the policy decision, observed effects,
verification status and verified bundle/proof paths.

**Status: preview.** Source lives in this repository; the package is **not
published to PyPI**. Local packaging metadata is in
[`pyproject.toml`](pyproject.toml). The guard does not reimplement policy,
sandboxing, signing or verification: the signed `qat` binary does that.

This is **process-level interception for actions you route through the guard**.
It is not syscall interception and it does not instrument arbitrary Python
functions. See [`../../docs/INTEGRATIONS.md`](../../docs/INTEGRATIONS.md) for
the full architecture, threat-model boundaries and adapter matrix.

## Use from this checkout

```python
import sys
from pathlib import Path

sys.path.insert(0, "integrations/python")  # or pip install -e integrations/python (local)
from qat_aegis_guard import guard_tool

workspace = Path("path/to/your/repo")
result = guard_tool(
    "write_changelog",
    lambda ctx: ctx.python("scripts/write_doc.py", "docs/changelog.md", "Release note"),
    workspace=workspace,
    # commit=False (default): trial copy only, real workspace untouched
)
print(result.summary())
print(result.effects)     # observed file effects, allowed or denied
print(result.reasons)     # e.g. ["write_not_allowed"]
print(result.bundle)      # *.aegis.json
print(result.proof)       # *.qat-proof
print(result.verified, result.key_pinned)  # verification report from qat aegis run
```

The callable is a **trial action builder**: it runs in your process and returns
what to execute (a `ToolAction`, argv sequence, or shell string). The returned
command runs in qat's disposable trial copy. `ctx.shell("...")` runs a platform
shell command; `ctx.python("scripts/tool.py", *args)` runs a Python script that
exists in the workspace copy.

Pass `commit=True` only when you explicitly want qat to apply allowed effects
to the real workspace after its preconditions and policy verdict pass. Blocked
effects are never applied.

## API

| Symbol | Purpose |
| --- | --- |
| `guard_tool(name, fn, *, workspace, commit=False, policy=None, on_block=None, ...)` | Run one action through `qat aegis run`; returns `GuardResult`. |
| `guard_command(name, command, **kwargs)` | Convenience wrapper when the action is already a command/argv/string. |
| `verify_bundle(bundle, *, public_key=None, qat_bin=None)` | Offline `qat aegis verify --json`; returns the report (valid or invalid). |
| `find_qat(qat_bin=None)` | Resolve the binary: explicit → `QAT_BIN` → repo `target/{debug,release}` → `PATH`. |
| `GuardResult` | `.ok`, `.allowed`, `.blocked`, `.committed`, `.commit_status`, `.reasons`, `.effects`, `.proof`, `.bundle`, `.receipt_id`, `.public_key`, `.verified`, `.key_pinned`, `.failed_checks`, `.execution`, `.summary()`, `.to_dict()`. |
| `ToolAction`, `GuardContext` | Action/argv and builder context (`ctx.shell`, `ctx.python`). |
| `on_block` / `raise_on_block` | Hook receiving the `GuardResult` on BLOCK / raise `AegisBlocked`. |
| `GuardError`, `GuardInvocationError`, `QatNotFoundError`, `AegisBlocked` | Typed failures; a policy BLOCK is normally returned, not raised. |

`policy` accepts `None` (qat default), a path to a policy JSON, or a mapping
with `"schema": "qat-aegis.policy/1"` (written to a temporary file for the run).
`home=`, `proof_out=` and `bundle_out=` map to the corresponding qat flags; they
must be outside the workspace. Without `home`, artifacts land in the normal QAT
home.

## Framework adapters

`qat_aegis_frameworks/` contains LangGraph, CrewAI, OpenAI Agents SDK, Claude
Agent SDK and MCP patterns plus a fully runnable generic dispatcher. Each
module's **handler core** is tested against the real binary; the **framework
wiring** is sample-only because those frameworks are not installed on the
build host. See [`../../docs/INTEGRATIONS.md`](../../docs/INTEGRATIONS.md) and
the module docstrings.

## Tests

From the repository root (needs a built `qat` binary; tested on Windows x64):

```powershell
python -m unittest discover -s integrations/python/tests -v
python integrations/examples/quickstart.py
```

The tests copy the harmless fixture in
[`../examples/fixtures/workspace`](../examples/fixtures/workspace) to temporary
directories. They never modify the real repository. A missing `qat` binary or
an unavailable OS confinement backend skips with a clear reason instead of
passing.
