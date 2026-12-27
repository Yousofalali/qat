# QAT Aegis Node client

Zero-dependency ESM client for the signed `qat` binary. It verifies Aegis
bundles, composes committed bundles, and runs a guarded command through
`qat aegis run` — all synchronously via `child_process.spawnSync`.

**Status: preview, not published to npm.** The package metadata in
[`package.json`](package.json) is marked `"private": true` to prevent an
accidental publish; `qat-aegis` is a working name and registry availability
was not checked. Nothing here is an independent reimplementation of policy,
signing or verification: the signed `qat` binary does the work.

The guard is **process-level interception for actions you route through it**,
not syscall interception. It does not wrap arbitrary file-writing functions:
the builder you pass returns the command to execute inside the disposable qat
trial. The real workspace changes only with `commit: true` and an ALLOW
verdict. See [`../../docs/INTEGRATIONS.md`](../../docs/INTEGRATIONS.md).

## Quick start

From this checkout (requires a built `target/debug/qat` or `QAT_BIN`):

```js
import { guardTool, verifyBundle } from "./sdks/node/qat-aegis.mjs";

const result = guardTool(
  "write_doc",
  (ctx) => ctx.node("scripts/write_doc.mjs", "docs/changelog.md", "Entry"),
  {
    workspace: "path/to/workspace",
    // commit: false (default) -> trial copy only; the real workspace is untouched
    // home: "path/to/qat-home", // optional; defaults to the normal QAT home
  },
);

console.log(result.summary());
console.log(result.allowed, result.reasons, result.effects);
console.log(result.bundle, result.proof, result.verified, result.keyPinned);

const report = verifyBundle(result.bundle);
console.log(report.valid, report.checks.length);
```

`ctx.node(script, ...args)` returns Node argv for a workspace-relative script
and adds `--preserve-symlinks-main`. **Why:** under the Windows AppContainer,
plain `node scripts/tool.mjs` exits with `EPERM: lstat 'C:\\'` during
main-module realpath resolution. The flag was verified to make the same
transaction succeed under `qat aegis run`; it is harmless on other platforms.
If you build argv yourself, include it.

Pass `commit: true` only on explicit operator approval. A blocked action is
never applied.

## API

| Export | Behavior |
| --- | --- |
| `findQat({qatBin, env?})` | Resolve the binary: explicit `qatBin` → `QAT_BIN` → repo `target/{debug,release}` → `PATH`. |
| `guardTool(name, fn, options)` | Run one action through `qat aegis run`; returns `GuardResult`. `fn` is a builder `(ctx) => command` or a fixed command (argv array, `{argv}`, or shell string). |
| `guardCommand(name, command, options)` | Alias for `guardTool` when the action is already a command. |
| `verifyBundle(bundle, {publicKey?, qatBin?, timeoutMs?})` | `qat aegis verify --json`; returns the report for valid (exit 0) **and** invalid (exit 1) bundles. |
| `composeBundles(bundles, {policy?, out?, qatBin?, timeoutMs?})` | `qat aegis compose --json`; returns the report for allow (exit 0) and block (exit 2). Post-hoc analysis, not a signed proof. |
| `shellCommand(command)`, `nodeCommand(script, ...args)` | Platform shell / Node argv helpers. |
| `QatAegisError`, `QatNotFoundError`, `QatInvocationError`, `AegisBlocked` | Typed failures. A policy BLOCK or commit failure is normally returned, not thrown. |

`guardTool` options: `workspace` (required), `commit` (default `false`),
`policy` (path, or an object with `"schema": "qat-aegis.policy/1"` written to
a temporary file), `onBlock(result)` (return value stored as
`result.blockResponse`), `raiseOnBlock`, `home`, `proofOut`, `bundleOut`,
`timeoutMs` (default 30000), `processTimeoutMs`, `confine`
(`"required"`/`"auto"`/`"off"`), `actor`, `preview`, `qatBin`.

`GuardResult` (camelCase): `ok`, `allowed`, `blocked`, `committed`, `dryRun`,
`commitRequested`, `commitStatus` (`dry_run`, `committed`, `rolled_back`,
`blocked`, `failed`), `decision`, `reasons`, `effects`, `proof`, `bundle`,
`receiptId`, `publicKey`, `verified`, `keyPinned`, `failedChecks`,
`verification`, `confinement`, `execution`, `workspace`, `command`, `raw`,
`blockResponse`; methods `summary()`, `toObject({includeRaw})`,
`raiseForBlock()`, and getters `changedPaths`, `deniedEffects`, `exitCode`,
`stdoutPreview`, `stderrPreview`.

`verified`/`keyPinned` come from the `verification` object emitted by
`qat aegis run`: qat re-verifies its own bundle and pins the freshly generated
bundle ledger key. That is self-consistency, not an out-of-band identity pin.
For a real trust decision, obtain the ledger key out of band and call
`verifyBundle(bundle, { publicKey })`.

### Synchronous by design

`spawnSync` is used so the client can be called from ordinary tool functions
without a Promise. It blocks the Node event loop for the duration of the qat
transaction. From an async framework, call it in a worker thread (for example
`await runInWorker(...)` with `node:worker_threads`), or invoke `qat` through
your own async subprocess wrapper. This module does not claim non-blocking
behavior.

## Tests

```powershell
node --test sdks/node/test_qat_aegis.mjs
```

Tested on Windows x64 with Node v26.15.1 and the debug `qat.exe` (AppContainer
backend). The 8 tests cover:

- `findQat` and missing-binary handling;
- offline verification of the tracked allowed bundle, key pinning, and the
  tampered sample (fails `receipt-id`);
- composition of committed bundles, duplicate-path reporting and rejection of
  a tampered input;
- a guarded Node tool: allowed dry run with unchanged real workspace,
  `--preview` stdout, explicit commit, blocked `Cargo.toml` write with
  `onBlock`, and verification of every bundle;
- the `.env` nuance (default policy discards the write; an explicit
  observable-env policy blocks it);
- a shell command with explicit `proofOut`/`bundleOut`;
- composing two fresh guarded committed bundles;
- typed input-validation and qat config errors.

Tests copy the fixture workspace under
[`../../integrations/examples/fixtures/workspace`](../../integrations/examples/fixtures/workspace)
to temporary directories; they never modify the repository. If qat is
missing, tests skip; if OS confinement is unavailable, the guard tests skip.

## Related

- [`integrations/python/qat_aegis_guard.py`](../../integrations/python/qat_aegis_guard.py)
  — Python guard with the same action-builders and policy model.
- [`integrations/python/qat_aegis_frameworks`](../../integrations/python/qat_aegis_frameworks)
  — framework adapters (LangGraph, CrewAI, OpenAI Agents SDK, Claude Agent SDK,
  MCP) plus a generic dispatcher.
- [`sdks/python/qat_aegis.py`](../python/qat_aegis.py) — existing thin Python
  client (`demo`, `verify`, `compose`, `run`); unchanged by this work.
- [`../../docs/INTEGRATIONS.md`](../../docs/INTEGRATIONS.md) — architecture,
  threat model, adapter matrix and distribution plan.
