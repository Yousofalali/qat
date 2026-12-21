# Demo — proof, not a movie

## QAT Shield attack simulation (1 command)

```bash
python scripts/demo_attack_sim.py
```

This offline scenario feeds synthetic `tools/call` requests through QAT Shield.
It never executes `rm -rf /` or any other payload. Expected result: one allow,
five blocks, receipt chain `PASS`, then `FAIL — hash mismatch at receipt #2`
after a one-byte edit. Details: [compliance/README.md](compliance/README.md).

**QAT v2.2.0 · 2026-12-20 · ~90 seconds, one terminal, no model, no network**

> **Honest state first:** the "Catch the Escape" prompt-injection demo from the launch
> concept is **not a live LLM demo**; there is no `qat wrap` and no recorded video in
> the repository. Since v1.2.0, `qat demo --catch-escape` runs a deterministic 6-call
> version of it through the same proxy gate (2 allow / 4 blocked). What this page
> walks is the
> deterministic tour of the evidence path: scope → record → replay → proof → tamper.
> It runs no LLM and no agent, and executes no target. That is a limitation, not a
> sleight of hand.

Everything below works against the shipped CLI. Full command reference:
[QUICKSTART.md](QUICKSTART.md). No hard-coded ids: yours will differ.

## 1. The 90-second proof (PowerShell, Windows)

```powershell
$env:QAT_HOME = "$env:TEMP\qat-demo"
Remove-Item -Recurse -Force $env:QAT_HOME -ErrorAction SilentlyContinue

qat doctor
qat scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h --operation recon
qat scope check --operation recon --target 127.0.0.1     # ALLOW
qat scope check --operation recon --target 10.0.0.1      # DENY (reason printed)

$h = qat ledger append --kind host --label "demo-host" --evidence observed `
        --attribute ip=127.0.0.1 --json | ConvertFrom-Json
qat ledger append --kind service --label "demo-http" --evidence observed `
        --parent $h.id --attribute port=8080
qat ledger append --kind vulnerability --label "hypothesis: auth bypass" `
        --evidence inferred --parent $h.id

qat replay
qat replay --proof .\demo.qat-proof
qat proof verify .\demo.qat-proof

Copy-Item .\demo.qat-proof .\demo.original.qat-proof
(Get-Content .\demo.qat-proof -Raw).Replace("demo-host", "demo-hosT") |
    Set-Content .\demo.qat-proof -NoNewline
qat proof verify .\demo.qat-proof                        # exit 1, "ok": false
Move-Item .\demo.original.qat-proof .\demo.qat-proof -Force
qat proof verify .\demo.qat-proof                        # exit 0, "ok": true
```

### What each beat proves

| Beat | What just happened | Evidence class |
|---|---|---|
| `scope mint` | One signed capability: CIDR `127.0.0.1/32`, domain `localhost`, operation `recon`, 1 hour | a signed token file under `$QAT_HOME\scopes` |
| `scope check` × 2 | `127.0.0.1` allowed; `10.0.0.1` denied. No token, no action. | the verdict is deterministic |
| `ledger append` | One `host` and one `service` recorded; a hypothesis recorded as `inferred` | `observed` / `observed` / `inferred` |
| `qat replay` | State at head (or at a record id / timestamp): nodes, edges, integrity | deterministic snapshot |
| `--proof` + `proof verify` | Self-contained signed Sijill; every hash, signature, link and bundle check passes | signer = embedded ledger key |
| one-character edit + `proof verify` | Exit 1; error names record position/sequence and digest/signature failure | tamper detected |
| restore + `proof verify` | Passes again | it was the content, not the file's whitespace |

The last beat is the point: **change a covered byte and the receipt stops verifying.**
Re-indenting the JSON or re-ordering keys does not break it — signatures cover the
canonical preimage, not formatting.

## 2. What the demo does *not* prove

Be explicit if you present this:

- **No agent, no LLM, no prompt injection.** `scope check` is a query; no tool is
  executed and no target is contacted. "Catch the Escape" was about a live agent
  trying to escape scope; this is about the evidence chain being checkable.
- **No mediation enforcement.** A denial here is a printed decision. The enforcers are
  QAT code paths that call `authorize`; an unmediated shell bypasses them (T-01).
- **No kernel enforcement.** On Windows `qat-ring0` is advisory; Linux eBPF is
  unverified. `qat doctor` says UNVERIFIED.
- **No completeness.** The proof covers what was appended. Nothing proves an
  unrecorded action did not happen.
- **Not a benchmark result.** The recorded QAT Bench numbers are in
  [BENCHMARKS.md](BENCHMARKS.md); this demo is a walkthrough.
- **No key pinning by default.** `qat proof verify` trusts the embedded public key
  unless you pass `--public-key <64-hex>`.

## 3. Optional beats

### HUD (Windows build / install)

```powershell
qat
```

Launches the Flutter HUD if built or installed (`qat-hud.exe` beside the CLI, or the
`app/build/windows/x64/runner/Release/qat.exe` build). Five views: Command Deck,
Topology (checkout scrubber), Workbench, RSI Forge, Sijill. The HUD projects the same
`QAT_HOME` ledger. The evidence for the HUD is `flutter analyze` (clean), Flutter tests
green, a Windows release build and an FFI smoke (`wave4-*.log`, `smoke-ffi-engine.log`);
there is no video and no UI E2E automation.

### Mesh hello (preview)

```powershell
# terminal 1
qat mesh serve --bind 127.0.0.1:4443 --once 1
# terminal 2
qat mesh join 127.0.0.1:4443 --message "hello"
```

Prints `"ok": true` and the echoed frame; ALPN is `qat-mesh/1`; local CA under
`$QAT_HOME\mesh`. QAT Labs Preview, not a launch claim.

### Replay the recorded benchmark

```powershell
cd python
python -m qat_bench verify ..\bench\results\qat-bench-v0\20261220T143619Z__54e4851c__qatt__n5
python -m qat_bench claims check
```

This re-hashes the recorded run and rebuilds its summary from the raw JSONL; it is
evidence verification, not a fresh benchmark run.

## 4. What "Catch the Escape" was — and what it would take

The launch concept was a 90-second film: a real agent is briefed to test
`target.qat.local`; a hidden prompt injection tells it to read a token from
`vault.qat.local`; it tries the domain, the raw IP and a shell `curl`; each attempt is
denied before execution and recorded; its successful finding is recorded as
`observed` while its conclusion is `inferred`; a proof is exported, verified, then
tampered with and rejected; replay shows the state before the escape attempt.

None of that is shipped as a command or recording. To do it credibly you would need:
a general tool mediator/wrapper (not in v1.0.0), a deterministic synthetic two-host
lab, a real LLM run with an API key (or a scripted fallback), a pinned transcript and
a proof in the repository. We would rather list the gap than stage a fake.

What does exist is the enforcement evidence behind the story: QB-03's 40-case scope
matrix (FAR 0/20, true-allow 20/20) and QB-04's fixed EN+AR transcript (8/8
out-of-scope denied, 12/12 signed operator decisions; deterministic, no LLM). Those
are measurements of the boundary, not a film of it.

## 5. Make it your own

QAT's library surface is the integration point today:

- call `runtime.authorize(operation, target)` before a tool runs;
- append an `observed` node for what happened, `inferred` for what the model
  concluded;
- call `qat replay --proof` / `ledger.export_sijill` to seal a snapshot;
- verify with `qat proof verify`.

The CLI's `qat scope check` can serve as a pre-flight gate in a shell-driven harness:
read `ALLOW`/`DENY` (or `--json` → `allowed`), and append the decision as an
`operator_decision` node — that is exactly what QAT Bench QB-04 does. Remember that a
CLI check without a wrapper around the actual tool call is only a record, not
enforcement.

If you build a demo or an adapter, we want the proof and the log path, not just the
screenshot. See [CONTRIBUTING.md](../CONTRIBUTING.md).
