# QAT integrations

The point is to be the proof layer inside tools people already use, not another
destination. This page lists working, sample and planned integrations, and the
status of each. **Status is explicit.**

> **Preview status.** Nothing in this page is published to PyPI, npm, the
> GitHub Action Marketplace or any framework registry, and no upstream PRs have
> been opened. "Tested" means executed on Windows x64 against the debug
> `qat.exe` in this checkout (Python 3.12.14, Node v26.15.1, AppContainer
> backend). Framework wiring is **sample-only** unless the table says
> otherwise. See [the upstream PR kit](launch/INTEGRATION_PRS.md) for research
> and the rules for proposing anything upstream.

## 1. Drop-in for agent builders: what this means

Two zero-dependency guards wrap `qat aegis run`:

| Guard | Path | What is tested |
| --- | --- | --- |
| Python | [`integrations/python/qat_aegis_guard.py`](../integrations/python/qat_aegis_guard.py) | 12 guard tests + 4 adapter/dispatcher tests against the real binary |
| Node | [`sdks/node/qat-aegis.mjs`](../sdks/node/qat-aegis.mjs) | 8 tests: `verify`, `compose`, guarded run, `.env` nuance, errors |

Both are **process-level interception for actions you route through them**.
They build argv, invoke the signed `qat` CLI, parse its JSON and return the
decision, verified bundle/proof paths and effect list. They do **not**
reimplement policy, sandboxing, signing or proof verification, and they do not
intercept syscalls or instrument arbitrary Python/Node functions.

The callable passed to the guard is a **trial action builder**:

```python
from qat_aegis_guard import guard_tool

result = guard_tool(
    "write_changelog",
    lambda ctx: ctx.python("scripts/write_doc.py", "docs/changelog.md", "Entry"),
    workspace="/path/to/repo",
    # commit=False (default): trial copy only; real workspace untouched
)
```

The builder runs in your process and returns the command to run. qat executes
that command in its confined, disposable trial copy and observes the real
effects. The default is a dry run. Pass `commit=True` only after explicit
approval; qat then applies allowed effects to the real workspace if its policy
verdict is ALLOW and its preconditions hold. A blocked action is never applied.

For work beyond filesystem effects — network calls, message sends, payments,
screen actions — use the pre-action gates (`qat proxy`, `qat wrap`,
`qat proxy-http`) or your own controls. Aegis does not observe those surfaces;
see [§7](#7-proof-model-verification-and-trust-boundaries).

## 2. Architecture

```text
agent framework / harness / custom loop
        │  (optional) adapter: LangGraph ToolNode, CrewAI @tool, OpenAI
        │  function_tool, Claude Agent SDK @tool / PreToolUse hook, MCP tool,
        │  generic dispatcher
        ▼
guard_tool(name, fn, workspace=…, commit=False, policy=None, on_block=None)
        │  1. fn(ctx) returns the command (argv; ctx.shell / ctx.python / ctx.node)
        │  2. temp policy file if policy is a mapping
        ▼
qat aegis run --workspace … [--commit] [--policy …] [--home/--bundle-out/--proof-out] --json -- COMMAND
        │  3. snapshot workspace → copy to trial (honouring copy_excludes)
        │  4. run COMMAND under OS confinement in the trial (cwd = trial root)
        │  5. diff before/after trees → effects → policy verdict
        │  6. ALLOW + --commit → preconditions → apply → post-scan (or block)
        │  7. sign receipt + effects + decision; write bundle + proof; re-verify
        ▼
GuardResult: ok, allowed/blocked, committed, reasons, effects, proof, bundle,
             receiptId, publicKey, verified/keyPinned, execution, raw JSON
```

Key properties:

- **Trial by default.** The real workspace is snapshotted and copied; the child
  runs with the trial copy as its working directory. Without `--commit` the
  real workspace is never written.
- **Effects, not command text, are judged.** The verdict is computed over
  observed creates/modifies/deletes in the trial, with a declarative policy.
- **Explicit commit.** `--commit` requires enforced OS confinement; commit
  preconditions and rollback behaviour are qat's ([AEGIS.md](AEGIS.md)).
- **The evidence is a signed bundle.** `qat aegis run --json` returns
  `{ok, receipt, proof, bundle, public_key, ledger, verification}`; the bundle
  is self-contained and verifiable offline with `qat aegis verify`.
- **The guard is thin.** qat's JSON is authoritative; the guard normalises
  `\\?\` paths, maps fields and surfaces errors. `result.raw` is the unmodified
  CLI payload.

### Components and where they live

| Piece | Path | Role |
| --- | --- | --- |
| Python guard | [`integrations/python/qat_aegis_guard.py`](../integrations/python/qat_aegis_guard.py) | `guard_tool`, `guard_command`, `verify_bundle`, `GuardResult`, policy mapping support, typed errors |
| Python adapters | [`integrations/python/qat_aegis_frameworks/`](../integrations/python/qat_aegis_frameworks) | Shared handler core + LangGraph, CrewAI, OpenAI Agents SDK, Claude Agent SDK, MCP and generic dispatcher patterns |
| Python packaging metadata | [`integrations/python/pyproject.toml`](../integrations/python/pyproject.toml) | Local `qat-aegis-guard` metadata; unpublished, not built on the preview host |
| Node client | [`sdks/node/qat-aegis.mjs`](../sdks/node/qat-aegis.mjs) | `guardTool`, `guardCommand`, `verifyBundle`, `composeBundles`, `GuardResult` |
| Node package metadata | [`sdks/node/package.json`](../sdks/node/package.json) | Working name `qat-aegis`, `private: true`, unpublished |
| Fixtures + demo | [`integrations/examples/`](../integrations/examples) | Harmless sample workspace, Python/Node tool scripts, policies, runnable `quickstart.py` |
| Existing Python SDK | [`sdks/python/qat_aegis.py`](../sdks/python/qat_aegis.py) | Thin `demo`/`verify`/`compose`/`run` client; unchanged; the guard is standalone and does not depend on it |
| Existing CI verifier | [`.github/actions/qat-aegis-verify/action.yml`](../.github/actions/qat-aegis-verify/action.yml) | Builds `qat` from a checkout and verifies an `.aegis.json` bundle; unchanged |
| Existing root action | [`action.yml`](../action.yml) | Composite `QAT Proof Verify` action for `.qat-proof` (verify/audit); unchanged |
| Older adapters | [`packaging/integrations/`](../packaging/integrations/) | Separate LangGraph/CrewAI/OpenAI callback and `qat brain decide` glue (`QAT_*` env, JSONL/ledger events); unchanged, not Aegis |
| Entry guide | [`integrations/README.md`](../integrations/README.md) | Matrix of tested vs sample-only, layout and commands |

## 3. Quick starts

All commands below assume the repository root and a built debug binary:

```powershell
cargo build -p qat-cli --bin qat
```

### 3.1 Python guard

The package is not on PyPI. Use it from the checkout, or install locally:

```powershell
# Option A: no install
$env:PYTHONPATH = "integrations/python"

# Option B: local editable install (not published; not tested on the preview host
# because setuptools is absent from the bundled runtime)
python -m pip install -e integrations/python
```

```python
from pathlib import Path
from qat_aegis_guard import guard_tool, verify_bundle

result = guard_tool(
    "write_release_note",
    lambda ctx: ctx.python("scripts/write_doc.py", "docs/release-notes.md", "Draft"),
    workspace=Path("integrations/examples/fixtures/workspace"),  # copy it first!
    home=Path("dist/my-qat-home"),     # optional; else normal QAT home
    qat_bin=r"target\debug\qat.exe",   # optional; else QAT_BIN, target/, PATH
)
print(result.summary())
print(result.allowed, result.reasons, result.effects)
print(result.bundle, result.proof, result.verified, result.key_pinned)
report = verify_bundle(result.bundle)  # independent `qat aegis verify`
assert report["valid"]
```

Do **not** run examples directly against template fixture files; the tests and
quickstart copy the fixture to temporary or `dist/` directories first.

### 3.2 Node client

```js
import { guardTool, verifyBundle } from "./sdks/node/qat-aegis.mjs";

const result = guardTool(
  "write_doc",
  (ctx) => ctx.node("scripts/write_doc.mjs", "docs/release-notes.md", "Draft"),
  { workspace: "path/to/a/copy/of/the/workspace" },
);

console.log(result.summary());
const report = verifyBundle(result.bundle);
console.log(report.valid, report.key_pinned);
```

`ctx.node()` adds `--preserve-symlinks-main`, which is required for Node scripts
under the Windows AppContainer (without it Node fails with `EPERM: lstat 'C:\\'`).
The Node client is synchronous (`spawnSync`) and has no CLI `bin`; see
[`sdks/node/README.md`](../sdks/node/README.md).

### 3.3 Runnable end-to-end demo

```powershell
python integrations/examples/quickstart.py --out dist\aegis-guard-demo
```

The quickstart copies the fixture workspace and performs five real
transactions: allowed dry run, blocked `Cargo.toml` write, explicit commit,
default-policy `.env` write (discarded and unobserved), and a `.env` write under
[`observable-env.json`](../integrations/examples/policies/observable-env.json)
(blocked with `denied_path`). It prints bundle/proof paths and verifies each
bundle independently.

### 3.4 Verify a bundle in CI

The existing Aegis verifier is a local composite action
([`.github/actions/qat-aegis-verify`](../.github/actions/qat-aegis-verify/action.yml)).
It expects a checkout of this repository, builds the release binary with Cargo,
and verifies the bundle:

```yaml
- name: Verify the Aegis bundle produced by the guarded job
  uses: ./.github/actions/qat-aegis-verify
  with:
    bundle: artifacts/trial.aegis.json
    public-key: ${{ vars.QAT_LEDGER_PUBLIC_KEY }}  # optional, out-of-band pin
```

The action writes a JSON report to `${{ steps.<id>.outputs.report }}` and fails
closed on an invalid bundle. It has no `branding` and is not on the GitHub
Marketplace; the root [`action.yml`](../action.yml) is a different, existing
Marketplace-shaped action that verifies `.qat-proof` files, not `.aegis.json`
bundles. Remote subdirectory use of the Aegis verifier
(`Yousofalali/qat/.github/actions/qat-aegis-verify@<ref>`) was not tested in this
preview; workflows inside a QAT checkout are the supported path today.

## 4. Python guard API

### 4.1 `guard_tool`

```python
guard_tool(
    name: str,
    fn: ActionLike,
    *,
    workspace: str | Path,          # required; real workspace
    commit: bool = False,           # default: trial only
    policy: str | Path | Mapping | None = None,
    on_block: Callable[[GuardResult], Any] | None = None,
    raise_on_block: bool = False,
    home: str | Path | None = None,
    proof_out: str | Path | None = None,
    bundle_out: str | Path | None = None,
    timeout_ms: int = 30_000,
    confine: str = "required",      # "required" | "auto" | "off"
    actor: str | None = None,
    preview: bool = False,
    qat_bin: str | Path | None = None,
    python_bin: str | Path | None = None,
    process_timeout_s: float | None = None,
) -> GuardResult
```

`fn` may be:

1. a callable **trial action builder** — `fn(ctx)` (or a zero-argument callable)
   returning an action; `ctx` is a `GuardContext` with `ctx.shell(script)`,
   `ctx.python(script, *args)`, `ctx.argv(...)` and `ctx.workspace`;
2. a `ToolAction(argv=(...), label=None)`;
3. an argv sequence (`list`/`tuple` of strings/paths), passed after `--`;
4. a shell string, run via `cmd.exe /C` on Windows or `/bin/sh -c` elsewhere.

The builder must be pure command construction. It runs **in your process** and
is not sandboxed; only the returned command executes under qat. If it raises,
the guard propagates the exception before invoking qat.

`ctx.python(script, *args)` requires a **workspace-relative** script so qat's
trial copy contains it. The interpreter (`python_bin` or `sys.executable`) must
be **outside** the workspace and QAT home; qat refuses a target program inside
either. This bites when a project's virtualenv lives inside the workspace: pass
a `python_bin` outside it. `ctx.shell` uses `cmd.exe`/`/bin/sh` from system
locations. qat's default policy denies child-process creation; scripts that
spawn further processes need `allow_process_create: true` in a deliberate
policy.

`policy`: `None` uses qat's default policy (allows writes to `src/**`,
`docs/**`, `tests/**`, `README.md`; denies `.env*`, `.git`, keys, secrets and
more; no deletes; 64 files / 2 MiB; no child processes; commit only on success).
A mapping must include `"schema": "qat-aegis.policy/1"`; it is written to a
temporary file for the run and qat fills omitted fields from its defaults. A
path is passed through as `--policy`. Unknown fields are rejected by qat and
surface as `GuardInvocationError`.

`home`, `proof_out`, `bundle_out` map directly to qat flags and must be outside
the workspace. Leave `home` unset to use the normal QAT home (`QAT_HOME` or
`~/.qat`); outputs default to `<home>/aegis/<receipt-id>.aegis.json` and
`.qat-proof`. The guard strips qat's `\\?\` extended-path prefix in returned
paths and checks the files exist.

`on_block(result)` runs only when the policy verdict is BLOCK. Its return value
is stored in `result.block_response`. It is **not** called for a commit failure
where the verdict was ALLOW; those return `ok=False`,
`commit_status="failed"`. `raise_on_block=True` raises `AegisBlocked` after the
hook.

`confine="off"` runs the action with your full OS authority outside the trial
cwd (qat's documented behaviour), records the run as unconfined, and it does
not verify as a valid Aegis transaction. Use it only for dry-run diagnostics;
`commit=True` with `off` is refused by qat. `confine="auto"` records an
unconfined fallback honestly; the guard's default `"required"` refuses to run
without an OS sandbox.

`preview=True` asks qat for bounded before/after and stdout/stderr previews.
They can contain secrets and are signed display hints, not recomputable proof.

### 4.2 `GuardResult`

| Field / method | Meaning |
| --- | --- |
| `ok` | qat's CLI verdict: bundle verifies, decision is ALLOW and commit did not fail. Matches qat exit 0 vs 2. |
| `allowed` / `blocked` | Policy verdict (`decision.outcome == "allow"` / `"block"`). |
| `committed` | `commit.status == "committed"`; effects applied to the real workspace. |
| `dry_run` | `commit.status == "dry_run"` (allowed, commit not requested). |
| `commit_requested`, `commit_status` | qat's `commit.requested` and status: `dry_run`, `committed`, `rolled_back`, `blocked`, `failed`. |
| `decision`, `reasons` | `{"outcome": …, "reasons": [...]}` and the reason list (for example `write_not_allowed`, `denied_path`, `command_exited_nonzero`, `execution_timed_out`). |
| `effects` | Observed effects: `kind` (`created`/`modified`/`deleted`), `path`, `allowed`, `reasons`, `bytes_changed`, before/after digests. |
| `changed_paths`, `denied_effects` | Convenience views. |
| `proof`, `bundle` | Normalised paths to the `.qat-proof` and `.aegis.json` files. |
| `receipt_id`, `public_key` | Receipt content id and the bundle's ledger public key. |
| `verified`, `key_pinned`, `verification`, `failed_checks` | qat's verification report from `run --json`: `verified` is `verification.valid`; `key_pinned` is true because the CLI pins the bundle's own freshly generated ledger key. |
| `confinement` | Backend, `enforced`, denial reporting and notes. |
| `execution` | Trial child `exit_code`, `timed_out`, `duration_ms`, stdout/stderr byte counts and hashes; previews only when `preview=True`. |
| `workspace`, `command` | Resolved real workspace and argv the guard executed. |
| `raw` | Unmodified CLI JSON. |
| `summary()`, `to_dict()`, `raise_for_block()` | Human text, JSON-safe dict (raw excluded by default), and `AegisBlocked` helper. |

Typed errors: `GuardError` (base), `QatNotFoundError`, `GuardInvocationError`
(unexpected exit / unparseable JSON; carries `argv`, `exit_code`, `stdout`,
`stderr`), `AegisBlocked`. A policy BLOCK, commit failure or invalid bundle is
normally **returned** as a `GuardResult` with `ok=False`, not raised.

### 4.3 Other exports

- `guard_command(name, command, **kwargs)` — same as `guard_tool` for a fixed
  command.
- `verify_bundle(bundle, public_key=None, qat_bin=None)` — runs
  `qat aegis verify --json`; returns the report for valid and invalid bundles
  (exit 0/1).
- `find_qat(qat_bin=None)` — explicit → `QAT_BIN` → repo
  `target/{debug,release}` → `PATH`.
- `shell_command`, `python_command`, `ToolAction`, `GuardContext` — helpers.

## 5. Node client

[`sdks/node/qat-aegis.mjs`](../sdks/node/qat-aegis.mjs) is an ESM module with no
dependencies and no `bin`. It exposes:

| Export | Behavior |
| --- | --- |
| `guardTool(name, fn, options)` | Builder `(ctx) => command` or fixed command; options: `workspace`, `commit`, `policy`, `onBlock`, `raiseOnBlock`, `home`, `proofOut`, `bundleOut`, `timeoutMs`, `processTimeoutMs`, `confine`, `actor`, `preview`, `qatBin`. |
| `guardCommand(name, command, options)` | Convenience alias. |
| `verifyBundle(bundle, {publicKey, qatBin, timeoutMs})` | Offline verify; returns reports for valid and invalid bundles. |
| `composeBundles(bundles, {policy, out, qatBin, timeoutMs})` | `qat aegis compose --json`; returns the report for allow (exit 0) and block (exit 2). |
| `findQat`, `shellCommand`, `nodeCommand` | Discovery and argv helpers. |

`GuardResult` uses camelCase: `ok`, `allowed`, `blocked`, `committed`, `dryRun`,
`commitRequested`, `commitStatus`, `decision`, `reasons`, `effects`, `proof`,
`bundle`, `receiptId`, `publicKey`, `verified`, `keyPinned`, `failedChecks`,
`verification`, `confinement`, `execution`, `workspace`, `command`, `raw`,
`blockResponse`; methods `summary()`, `toObject({includeRaw})`,
`raiseForBlock()`; getters `changedPaths`, `deniedEffects`, `exitCode`,
`stdoutPreview`, `stderrPreview`. Errors mirror Python:
`QatAegisError`, `QatNotFoundError`, `QatInvocationError`, `AegisBlocked`.

**Synchronous by design.** `spawnSync` allows the client to be called from
ordinary tool functions without a Promise, but it blocks the Node event loop
for the duration of the qat transaction. In an async framework, run it in a
worker thread or use your own async subprocess wrapper. No non-blocking claim
is made.

**Tested `compose`.** The Node tests compose both the tracked example bundles
and two fresh guarded committed bundles; the compose report is deterministic
post-hoc analysis and is **not** a signed proof. Compose counts only verified,
committed transactions; blocked, dry-run, rolled-back or invalid inputs are
listed but not counted.

## 6. Framework adapters

Each adapter module separates a **handler core** (`guarded_write_doc`), which
calls the tested Python guard and runs the sample workspace tool through real
qat, from **framework wiring** (`build_*`), which imports the external framework
lazily. The handler cores are tested; the wiring has **not been executed
against the frameworks** because those packages are not installed on the build
host. No framework was installed or tested as part of this work.

| Pattern | File | Handler core | Framework wiring | Notes |
| --- | --- | --- | --- | --- |
| LangGraph tool node | [`langgraph_tool_node.py`](../integrations/python/qat_aegis_frameworks/langgraph_tool_node.py) | Tested with real qat | **Not executed against LangGraph** | `build_langgraph_tool()` returns `(write_doc_tool, ToolNode([write_doc_tool]))` using `langchain_core.tools.tool` and `langgraph.prebuilt.ToolNode`. |
| CrewAI tool | [`crewai_tool.py`](../integrations/python/qat_aegis_frameworks/crewai_tool.py) | Tested with real qat | **Not executed against CrewAI** | Uses `crewai.tools.tool`; pass the result in `Agent(tools=[...])`. |
| OpenAI Agents SDK function tool | [`openai_agents_tool.py`](../integrations/python/qat_aegis_frameworks/openai_agents_tool.py) | Tested with real qat | **Not executed against the OpenAI Agents SDK** | Async `@function_tool` offloads qat with `asyncio.to_thread`; `build_openai_agent()` returns an `Agent` with only the guarded tool. |
| Claude Agent SDK tool + permission hook | [`claude_agent_sdk_adapter.py`](../integrations/python/qat_aegis_frameworks/claude_agent_sdk_adapter.py) | Tested with real qat; hook callback tested in isolation | **Not executed against the Claude Agent SDK** | `@tool` + `create_sdk_mcp_server` (in-process MCP) does the write; `build_claude_options()` removes built-ins with `tools=[]` and/or registers a `PreToolUse` hook (with `on_failure="block"`) denying `Write`, `Edit`, `NotebookEdit`, `Bash`. |
| MCP server tool | [`mcp_server_tool.py`](../integrations/python/qat_aegis_frameworks/mcp_server_tool.py) | Tested with real qat | **Not executed against the MCP Python SDK** | Imports `MCPServer` from `mcp.server` (MCP Python SDK v2) and falls back to v1 `mcp.server.fastmcp.FastMCP`; `@mcp.tool()` exposes `write_doc`. |
| Generic dispatcher | [`generic_dispatcher.py`](../integrations/python/qat_aegis_frameworks/generic_dispatcher.py) | **Fully tested and runnable** | n/a — no framework | Maps names to action builders; `dispatch()` returns JSON-safe payloads, `call()` returns `GuardResult`; supports per-tool `commit`/`policy`/`on_block`. |

Status of framework-specific APIs was checked against current public
documentation (December 2026):

- LangChain's contributing docs state that new integrations are not accepted
  as PRs to `langchain-ai` repositories and must be published independently on
  PyPI/npm; LangGraph uses the ``@tool`` + `ToolNode` contract shown here.
- CrewAI's `crewAIInc/crewAI-tools` accepts tools that follow its
  `BUILDING_TOOLS.md` checklist (`BaseTool` subclass under
  `crewai_tools/tools/<name>/`, `args_schema`, tests, README); an application
  recipe like the one here is not itself a submission.
- The OpenAI Agents SDK exposes `function_tool` and tool guardrails; the
  adapter wraps the effect in a function tool rather than reimplementing
  guardrails.
- The Claude Agent SDK Python docs document `@tool`,
  `create_sdk_mcp_server`, `ClaudeAgentOptions(tools=[], allowed_tools=[…])`,
  `HookMatcher`, and `PreToolUse` hooks returning
  `hookSpecificOutput.permissionDecision = "deny"`. The hook is a routing /
  defect-prevention control, not an OS sandbox.
- The MCP Python SDK v2 renamed `FastMCP` to `MCPServer` and moved it to
  `mcp.server`; v1 sync handlers run on a worker thread in v2, which suits the
  blocking qat call.

**Pattern in one paragraph.** For every framework the rule is the same: keep
the side effect in the guarded command, not in framework code. A tool function
is a thin wrapper that (1) builds the action from its arguments, (2) calls the
tested guard, and (3) returns the JSON payload (decision, effects, reasons,
verified bundle/proof paths) to the model. If a framework offers permission
hooks or tool guardrails, use them to deny direct write/shell tools and steer
the model to the guarded tool; do not mistake a permission hook for a sandbox.

## 7. Proof model, verification and trust boundaries

### What the receipt proves

For a valid Aegis bundle, the verifier recomputes the receipt id, policy hash,
tree roots, effect diff, effect root, policy verdict and commit state, and
checks the Ed25519 Sijill signatures and ledger anchors. The bundle binds:
who/what/where (actor label, command program + argv hash, workspace label and
path hash), the effect policy and hash, before/after tree roots, observed
effects, the policy verdict and reasons, confinement backend/enforcement,
execution facts, and commit status. Details: [AEGIS.md](AEGIS.md),
[AEGIS_ARCHITECTURE.md](AEGIS_ARCHITECTURE.md), and the
[draft specification](specs/draft-almalkawi-qat-aegis-effect-receipts-00.md).

### What it does not prove

- **Trusted recorder.** A compromised host, qat binary or environment can
  fabricate a self-consistent proof. F2 evidence assumes the recorder is not
  compromised. There is no remote attestation, TEE or independent witness in
  this preview. See [THREAT_MODEL.md](THREAT_MODEL.md) and
  [`research/08-aegis-redteam.md`](../research/08-aegis-redteam.md).
- **Process-level, not syscall-level.** Aegis observes files in the trial
  workspace copy (minus `copy_excludes`). It does not observe network calls,
  message sends, payments, screen actions or process effects. The OS sandbox
  may deny some of them, but the receipt does not prove absence beyond its
  observed surface. The guard only covers actions you route through it.
- **No firewall around your framework.** The agent process, framework hooks
  and any unguarded tools are outside the trial. A model that can call a raw
  `Bash`/`Write` tool outside the guard is not constrained by Aegis; the
  Claude adapter therefore removes built-ins or denies them with a
  `PreToolUse` hook, and other adapters attach only the guarded tool.
- **Identity is not pinned by default.** Each Aegis v0 transaction uses a fresh
  in-memory ledger/key. `qat aegis run` re-verifies with the bundle's own key
  (`verified=True`, `key_pinned=True`), and `qat aegis verify` without a key
  reports self-consistency (`key_pinned=False`). That is not evidence of *who*
  produced it. For an identity decision, obtain the ledger public key out of
  band and pin it with `qat aegis verify --public-key` / `verify_bundle(...,
  public_key=...)`. Out-of-band key distribution for fresh per-transaction keys
  is a preview gap.
- **The policy is not a safety proof.** A valid proof of a weak policy's
  verdict is still valid. The default policy is conservative but not a
  guarantee about your business rules.
- **The tool name is not signed.** The guard's `name` is a local label. The
  receipt records the command program basename, argv hash and count — not the
  framework tool name.
- **Previews are signed claims.** `--preview` before/after and stdout/stderr
  previews can leak secrets; they are signed but not independently recomputable
  and may be incomplete. Guard action builders should not put secrets on the
  command line.
- **Commit and metadata limits.** Commit is optimistic and best-effort across
  files, not crash-atomic. File modes, read-only attributes, owners, ACLs and
  xattrs are not in the effect list or restored by rollback. Empty directories
  and excluded paths are invisible. Symlinks are refused except excluded trees;
  NTFS alternate data streams are refused on Windows.
- **Backend limits.** Windows AppContainer blocks network (including loopback)
  and does not report per-operation denials; Linux Landlock cannot filter TCP
  by destination and lacks a general process-tree kill; macOS/other Unix have
  no backend, so `--confine required` refuses. Only Windows x64 was exercised
  for this integration work; Linux/macOS paths are implemented but untested.
- **Not a network/MCP gate.** `qat aegis run` gates file effects of a command.
  For MCP tool calls before they reach a server, use `qat proxy`/`qat wrap`
  and [`HTTP_PROXY.md`](HTTP_PROXY.md); for post-hoc cross-agent budgets use
  `qat aegis compose` ([COMPOSITION.md](COMPOSITION.md)), which is analysis,
  not a live gate or signed proof.

### The `.env` nuance (tested)

The default policy lists `**/.env` in both `deny_write` and `copy_excludes`.
Because excluded paths are not copied into the trial and not part of the
observable tree, a command that writes `.env` inside the trial changes only the
discarded copy: the decision can be ALLOW with **no effects reported**, and the
real `.env` is unchanged. That is not the same as policing the write. The
guard tests demonstrate both behaviours:

- default policy: `.env` write → allowed, zero effects, `.env` absent from the
  trial tree (see `test_default_policy_env_write_is_discarded_not_blocked`);
- deliberate policy [`observable-env.json`](../integrations/examples/policies/observable-env.json)
  removes `.env` from `copy_excludes` while keeping the deny rule: the write is
  observed as `.env`, denied with `denied_path`, never committed
  (`test_observable_env_policy_blocks_env_write`);
- a blocked write to a copied-but-not-allowed file such as `Cargo.toml` yields
  `write_not_allowed` and no real change.

If you need `.env` gated rather than merely discarded, make it observable and
accept that its contents then enter the trial copy; qat's `copy_excludes`
documents how to widen or narrow this deliberately.

## 8. Other integration routes

The sections below cover the wider QAT ecosystem. They are not part of the
tested Python/Node guards in §1–§6; status is stated per item.

### Claude Code / Claude plugin

**Working now (local checkout validated):**

```text
/plugin install qat --marketplace Yousofalali/qat
```

Or add the marketplace and install manually:

```text
/plugin marketplace add Yousofalali/qat
/plugin install qat@qat
```

The plugin bundles the QAT skill, the read-only MCP server, signed evidence
hooks (below) and a one-step `qat aegis demo` workflow. Validate with
`claude plugin validate .`. The Claude Agent SDK adapter in §6 is a separate,
sample-only pattern.

### Claude Code evidence plugin

**Working now (local checkout validated):** the same root `qat` plugin
(v2.7.0) installs signed evidence hooks from
[`hooks/hooks.json`](../hooks/hooks.json), backed by
[`scripts/qat_evidence.py`](../scripts/qat_evidence.py) (Python 3 stdlib only;
exec form `python` + args). The hooks cover `SessionStart`, `PreToolUse` (all
tools), `PostToolUse`, `PostToolUseFailure` and `SessionEnd`, and append
hash-only `syscall-event` nodes (chained with `--parent`) to the local signed
ledger through the QAT CLI. `Write`, `Edit`, `MultiEdit` and `NotebookEdit`
record the target path and SHA-256 before and after the tool runs; other tools
record `tool_input`/`tool_response` SHA-256, `is_error`, `cwd`, `session_id`
and `tool_use_id`. At `SessionEnd` the hook appends an end node, exports a
signed `.qat-proof` to `QAT_HOME/claude-evidence/<session-id>.qat-proof`, and
checks it with `qat proof verify` and `qat ledger verify` (results go to state
and a `.proof-status.json` sidecar). The `SessionEnd` hook timeout is 30 s
because proof export exceeds the 1.5 s default budget.

An optional deterministic deny policy (`QAT_CLAUDE_POLICY` or
`<cwd>/.qat/claude-evidence-policy.json`) supports `deny_tools`,
`deny_bash_patterns` (Python regex, `Bash` only) and `deny_paths` (`fnmatch`,
the four file tools). `PreToolUse` denies through the documented
`hookSpecificOutput` / `permissionDecision: "deny"` shape. A configured but
malformed or missing policy fails closed; evidence errors fail open for allowed
calls and never suppress a deny.

Run the real-binary hook tests with
`python -m unittest discover -s integrations/claude-code/tests -v` (throwaway
`QAT_HOME`, real `qat`; skipped when `qat` is unavailable). Full guide, policy
schema, verification commands and limits:
[`docs/CLAUDE_CODE_EVIDENCE_PLUGIN.md`](CLAUDE_CODE_EVIDENCE_PLUGIN.md) and the
[`qat-evidence` skill](../skills/qat-evidence/SKILL.md).

**Trust limits:** hooks run outside Claude Code's sandbox; file hashes cover
only `Write`/`Edit`/`MultiEdit`/`NotebookEdit` targets; `Bash` effects are not
observed unless routed through QAT's proxy/Aegis; no raw tool input, response,
prompt or file content is stored; the local signing key is self-consistent
unless pinned out of band; hook deny is an extra deterministic control, not a
replacement for OS sandboxing/permissions; users can disable hooks unless
managed settings enforce them.

### Any agent that reads `SKILL.md`

Copy [`skills/qat/SKILL.md`](../skills/qat/SKILL.md) into the agent's skills
folder (Claude Code, Codex, Cursor, OpenCode, Copilot, DSH, etc.). The skill
teaches:

- trial-run before commit;
- how to read the effect list and policy reasons;
- offline verification;
- when to call `human.escalate_signed`;
- how to probe an MCP target safely.

### Claude Desktop / Cursor / VS Code / Copilot / Gemini CLI

For local **stdio** MCP servers:

```bash
qat wrap --list
qat wrap
# restart the agent; wrappers can be removed with:
qat wrap --undo
```

For remote **Streamable HTTP** MCP servers (preview in this branch):

```bash
qat proxy-http --auto-scope --workspace . --url https://example/mcp \
  --proof-out session.qat-proof
```

The agent still launches a stdio command; QAT POSTs allowed messages upstream
and blocks a denied `tools/call` before it leaves. OAuth and HTTP-only client
URLs are not covered yet; see [HTTP_PROXY.md](HTTP_PROXY.md).

### ECC / agent-harness operating systems

ECC's multi-harness skill/plugin ecosystem is a distribution layer, not a
competitor. Recommended:

1. install the QAT plugin/skill;
2. keep ECC's AgentShield for config/prompt scanning; use QAT for runtime
   effects and evidence;
3. for consequential commands, route the tool through the guard (trial), inspect
   the effect list, then enable `commit=True` only on explicit approval — or run
   `qat aegis run --workspace . -- <cmd>` followed by `--commit` manually;
4. attach `qat-oracle` for R2/R3 approvals.

Do not auto-merge QAT into ECC's hooks without their review; open a focused
integration PR or publish the skill first.

### Busbar / Bifrost and other MCP gateways

**Design, not built:** pair a gateway's pre-action authority with QAT's
post-effect receipt.

1. Gateway enforces model routing, credentials, budgets and MCP/A2A allowlists
   before dispatch.
2. For consequential **local command** tool calls, the gateway or a QAT
   sidecar can start an Aegis effect transaction; the trial child runs the
   command and the gateway receives the signed receipt to emit beside its
   preflight decision digest.
3. A future Busbar `kind: hook` or `busbar-webrequest-hook` sidecar can act as
   an evidence tap; it must never be a bypass of Busbar's own policy.

MCP gateway hook systems (for example ContextForge's CPEX plugin framework with
`tool_pre_invoke`/`tool_post_invoke`, or Docker MCP Gateway interceptors) are
natural places for **QAT proof/receipt** hooks and `qat proxy`-style gates. They
are a weaker fit for `qat aegis run`, because they see an MCP request rather
than a filesystem effect transaction. Do not claim integration until a real
sidecar/hook and a test are in a repo; see
[the PR kit](launch/INTEGRATION_PRS.md).

### Pane / T3 Code / agent managers

Use their native approval/notify surfaces for UX, and QAT Oracle for the
cryptographically bound decision:

```bash
qat-oracle mcp --home ~/.qat/oracle
```

The agent calls `human.escalate_signed`; Pane/T3 or the Bench OS operator sees
the request; `qat-oracle respond` signs a decision; the agent calls
`human_get_decision` and includes the response with the Aegis receipt.

For worktree managers, each manager worktree is a natural trial boundary; a
QAT Aegis transaction can run inside it and prove the effect set before a merge.
Pane and T3 are not bundled and no code is copied.

### Agent-Reach / web-ingestion agents

Agent-Reach fetches untrusted web content into an agent's context. Treat every
result as adversarial input:

- route write/pay/message actions through QAT Aegis;
- use `qat proxy-http` for remote MCP servers once merged;
- apply a policy that allows reading/searching and escalates sends, payments
  and deletes;
- never claim the gate detects prompt injection in fetched text. It gates
  effects, not beliefs.

### reverse-api-engineer / generated API clients

RAE generates clients and MCP servers from browser traffic. Those artifacts are
untrusted code until reviewed.

1. run `qat-probe` (or `qat-probe demo` for the harness) on the generated MCP
   server before first use;
2. wrap it with `qat proxy --auto-scope -- <server command>` (stdio) or
   `qat proxy-http` (remote);
3. for generated scripts that write files, use `qat aegis run` (or route them
   through the guard with a workspace script);
4. inspect generated `.env.example` and never commit real tokens.

### Decepticon / T3MP3ST / offensive research

QAT does not compete on exploitation breadth. It can supply:

- a portable **proof-of-finding** for an authorized finding (minimized,
  redacted, signed);
- an effect transaction for a remediation command;
- a signed regression vector so a fix is re-tested and recorded.

No code reuse from AGPL red-team projects; interoperability only. Every target
needs explicit written authorization. QAT is not a CNA and does not auto-assign
CVE/CVSS.

### CI / release pipeline

`tools/evidence` turns claims and checks into signed verification receipts and
a deterministic changelog (see [RELEASE_EVIDENCE.md](RELEASE_EVIDENCE.md)).
Run it locally or in a workflow; pin the public key out of band before trusting
the demo key. For Aegis bundles, use the local composite action described in
[§3.4](#34-verify-a-bundle-in-ci); for `.qat-proof` files, the root
[`action.yml`](../action.yml) provides the existing verify/audit action. Neither
is on the Marketplace.

### Insurers, brokers and auditors

Three artifacts are the opening conversation, not a certification:

1. a verified Aegis receipt (F2) with pins;
2. an anchored/witnessed receipt (F3) when implemented;
3. a signed Oracle decision (F4) with a named role, scope and expiry.

Use [DESIGN_PARTNERS.md](launch/DESIGN_PARTNERS.md) for the pilot offer. Never
call a pilot “insured”.

## 9. Tests and evidence

Tested on Windows x64 with the debug binary from this checkout. Commands run
from the repository root:

```powershell
python -m unittest discover -s integrations/python/tests -p "test_guard.py" -v      # 12 tests
python -m unittest discover -s integrations/python/tests -p "test_adapters.py" -v   # 4 tests
node --test sdks/node/test_qat_aegis.mjs                                            # 8 tests
python integrations/examples/quickstart.py --out dist\aegis-guard-demo              # 5 transactions
```

What the tests actually verify against `qat.exe`:

- **Python guard (12):** binary discovery; offline `verify` of tracked allowed,
  tampered and key-pinned bundles; allowed dry run with byte-identical real
  workspace and independent verification; explicit commit applying an allowed
  effect; blocked `Cargo.toml` write with `commit=True` leaving the workspace
  untouched and `on_block` called; dry-run block hooks and `raise_on_block`;
  default-policy `.env` invisibility; observable-env policy blocking `.env`
  with `denied_path` and verifying the bundle; inline policy mapping;
  shell/argv/zero-arg/ToolAction forms; typed invocation errors and input
  validation; explicit `proof_out`/`bundle_out` and opt-in previews.
- **Adapters/dispatcher (4):** every adapter module imports without its
  external framework; each adapter's handler core produces a verified
  `allowed_trial` payload for its own effect with the real workspace unchanged;
  the Claude `PreToolUse` hook returns the documented deny shape for direct
  write/shell tools and `{}` for guarded/read-only tools and wrong events; the
  generic dispatcher routes, blocks, commits, and rejects bad registrations.
- **Node (8):** discovery; bundle verify + key pin + tamper detection;
  composition of tracked bundles, duplicate paths and tampered-input rejection;
  guarded Node tool dry run/commit/block with `onBlock`; `.env` nuance; shell
  command with explicit outputs; composition of fresh guarded committed
  bundles; typed validation/config errors.
- **Quickstart (5):** allowed trial, blocked `Cargo.toml`, explicit commit,
  default `.env` discarded/unobserved, observable `.env` blocked; each bundle
  independently verified.

Not covered: external framework execution; Linux/macOS confinement; network
effects; `--confine auto/off` paths (only the default `required` was exercised);
large workspaces or the file/byte limits; `qat aegis run` commit-failure
rollback paths (blocked-before-apply is covered, rollback after a detected apply
failure is not). The tests skip when qat is missing and skip the class if the
host lacks an OS confinement backend, instead of reporting a pass.

No secrets or credentials are embedded. Fixture `.env` contains
`DEMO_ONLY=not-a-real-secret`. All tests use temporary directories.

## 10. Distribution next steps

Nothing below has been published. These are the planned routes and the gaps to
close first.

### PyPI

- **Working name:** `qat-aegis-guard` (unpublished). Existing `packaging/pypi`
  builds the separate `qat-proxy` launcher; no guard package exists there.
- **To do:** build sdist/wheel in an environment with `setuptools` (absent from
  the preview runtime, so `integrations/python/pyproject.toml` was only
  TOML-validated, never built); verify a clean-venv install from the wheel;
  decide whether the framework adapters ship in the same distribution (they
  currently do) and whether framework extras are declared; add a package test
  that imports the installed module; publish to TestPyPI, then PyPI with
  trusted publishing; pin/recommend a qat CLI version.
- **Blocker:** the guard needs a `qat` binary. The preview ships Windows x64
  binaries only; Linux/macOS CLI distribution is not provided. A guard package
  without an install path for `qat` is only half drop-in. Keep the thin-wrapper
  disclaimer; do not vendor the binary into the wheel without a release and
  checksum strategy.

### npm

- **Working name:** `qat-aegis`; `package.json` is `private: true` to prevent
  accidental publish. Existing `packaging/npm` publishes the separate
  `@yousofalali/qat-proxy` launcher. Registry name availability was not checked;
  reconcile naming (and any multi-registry packaging work under `packaging/`)
  before publishing.
- **To do:** `npm pack` and install from the tarball in a clean directory; add
  provenance publishing; decide whether a CLI `bin` is wanted (none today);
  document Node >=20 and the blocking `spawnSync` behavior; keep the package
  zero-dependency and thin.

### GitHub Action Marketplace

- The root [`action.yml`](../action.yml) is the existing Marketplace-shaped
  action for `.qat-proof` verify/audit. The Aegis bundle verifier exists only as
  the local composite action [`.github/actions/qat-aegis-verify`](../.github/actions/qat-aegis-verify/action.yml),
  which builds `qat` from a checkout and lacks Marketplace metadata.
- **To do (owner/permissions):** add an `aegis` mode to the root action (or a
  new dedicated Marketplace action) that downloads a release binary supporting
  `qat aegis verify`, checks release checksums, verifies the bundle, and emits
  the report as an output/artifact. Validate on a tag. This needs a release
  asset that supports Aegis and is outside this task's scope.

### Framework ecosystems

- Only propose adapters upstream after they are tested against the real
  framework version and after confirming that the maintainers accept this kind
  of integration. LangChain's policy excludes new integrations from its core
  repos; LlamaIndex's external-tool contribution route was being clarified in
  an open issue/PR at research time; AutoGen is in maintenance and points to
  Microsoft Agent Framework. See
  [the PR kit](launch/INTEGRATION_PRS.md) for the per-candidate analysis, PR
  templates and anti-spam rule. **No external PRs, issues or comments were
  opened for this work.**

### Claude plugin / skill

The plugin, skill and local MCP server are already in-tree (see §8). Marketplace
submission for the Claude plugin is owner-only and not done. The Aegis guard
adapters do not change that.

## 11. Known gaps and non-claims

- No external framework has been installed or executed against the adapters;
  handler cores are tested, wiring is sample-only.
- No published packages, Marketplace listing, or upstream PRs.
- Python package metadata was not built; Node package was not packed or
  installed from a tarball.
- No independent verifier in the guards; both call the signed `qat` binary.
  The guard is not a trust root.
- No syscall interception, no in-process instrumentation of arbitrary tool
  functions, no network/payment/message gating.
- No async Python guard API: `guard_tool` blocks; async frameworks should call
  it in a worker thread (the OpenAI/Claude adapter samples demonstrate
  `asyncio.to_thread`).
- No persistent Aegis ledger, external witness or key-pinning workflow across
  transactions; each run uses a fresh ledger key in the bundle.
- No Linux/macOS run of this integration suite on the preview host.
- Do not describe a guard or integration as "sandboxing the agent": it gates
  the command you route through it. Do not call a verified bundle
  "authenticated" without an out-of-band key pin. Do not call a pilot
  “insured”.
