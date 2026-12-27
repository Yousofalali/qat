# QAT Aegis HUD — live evidence-room readiness

**Status:** preview self-check on `feat/aegis-omega`, in tree and covered by unit tests · not an external audit · output is not signed evidence  
**Command:** `qat aegis-hud [--once] [--json] [--interval-ms <MS>] [--no-color]`

`qat aegis-hud` is a terminal readiness dashboard for the QAT Aegis preview. Each frame re-runs a fixed set of real local checks against the sample bundles shipped in this repository and shows, per check, a PASS/FAIL marker (or WARN for the informational host probe), wall-clock latency, the values the check actually observed, and a timestamp. On an interactive terminal it redraws on an interval until Ctrl+C.

It answers a narrow question: **are the shipped Aegis samples still internally verifiable, is the shipped tampered sample still rejected, does two-copy composition still aggregate to an allowed result, and does this host report a confinement backend?**

Every frame loads files and calls the real library functions — `qat_aegis::verify_bundle`, `qat_aegis::compose_now`, and `qat_aegis::confinement_available` — and reports what they returned. No row is a pre-recorded or hard-coded success line.

## Run it

Build the CLI and run from the repository root:

```powershell
cargo build -p qat-cli --bin qat

.\target\debug\qat.exe aegis-hud                 # live on a TTY; one plain frame otherwise
.\target\debug\qat.exe aegis-hud --once          # one frame, friendly for logs and pipes
.\target\debug\qat.exe aegis-hud --json          # one machine-readable report (implies --once)
.\target\debug\qat.exe aegis-hud --interval-ms 2000
.\target\debug\qat.exe aegis-hud --no-color      # redraw without SGR colors
```

On Unix the binary is `./target/debug/qat` with the same flags. With Cargo:

```powershell
cargo run -p qat-cli -- aegis-hud --once
cargo run -p qat-cli -- aegis-hud --json
```

`qat --help` lists `aegis-hud` as a top-level command; `qat aegis-hud --help` lists its flags.

### Flags and terminal behavior

| Flag / condition | Behavior |
| --- | --- |
| no flags, stdout is a TTY | Live mode: clear, redraw and re-check every interval until Ctrl+C. |
| no flags, stdout is not a TTY | One plain frame (no ANSI at all), then exit with the check status. |
| `--once` | One frame. No screen clear, no cursor control, no `Ctrl+C to exit` hint. Colors are emitted only if stdout is a TTY and `--no-color` is absent, so redirected output is plain. |
| `--json` | One JSON object (plus newline) on stdout, no ANSI, implies `--once` and takes precedence over `--once`/`--interval-ms`. |
| `--interval-ms <MS>` | Live refresh interval. Default `1500`; accepted range `250..=60000`. Ignored in `--once`, `--json`, and non-TTY fallback. Evaluation time counts toward the interval. |
| `--no-color` | Removes SGR color codes. Live mode still emits clear/home/cursor hide/show control sequences. |

Live frames use ANSI cursor-hide (`ESC[?25l`), clear (`ESC[2J`), home (`ESC[H`), and cursor-show (`ESC[?25h`). There is no alternate screen. The cursor is shown at the end of every frame, so Ctrl+C while the dashboard is waiting between frames leaves the terminal usable. Ctrl+C uses the default process termination; it is not a check verdict. If a frame is interrupted mid-draw, the cursor can remain hidden until the terminal resets it. Live mode needs a terminal that understands ANSI sequences (for example Windows Terminal); otherwise use `--once`.

Live mode keeps refreshing even when checks fail. The 0/1 check exit status applies to `--once`, `--json`, and the non-TTY single-frame fallback. Clap argument errors (for example `--interval-ms 10`) exit `2`.

### Exit status

- `0` — every **required** check passed.
- `1` — at least one required check failed. The frame or JSON report is still printed; `main` adds `qat: aegis-hud required checks failed` on stderr.

`--json` keeps stdout a single valid JSON document on failure. The informational `host-confinement` row never changes the exit status (see below).

## Where it looks for files

The HUD needs three repository-relative sample files:

- `examples/aegis-demo/allowed.aegis.json` — used by `allowed-bundle` and `composition`
- `examples/aegis-demo/blocked.aegis.json` — used by `blocked-bundle`
- `docs/wasm/sample-tampered.aegis.json` — used by `tampered-sample`

Search roots are collected in this order: the current working directory, then each of its ancestors, then the running executable's directory and each of its ancestors. Duplicate roots are removed, keeping the first occurrence. For each asset, the first root whose candidate is an existing regular file is used.

This makes the HUD work from the repository root, from a subdirectory such as `crates/qat-cli` (the cwd ancestors include the root), and from a packaged layout where `examples/` and `docs/` sit next to the executable or above `bin/` (the executable ancestors include the package root).

If no candidate exists, that check is a **FAIL** with an actionable detail naming the missing repository-relative path, the candidate roots searched, and the instruction to run from the QAT repository root or a package containing `examples/aegis-demo` and `docs/wasm`. It does not panic and there is no hidden embedded copy. A file that exists but cannot be read or parsed is also a FAIL naming the path and error.

Because cwd roots come first, a different copy in the working directory takes precedence over the checkout's copy. The HUD verifies whichever files it finds. For a specific bundle, use `qat aegis verify <bundle>` (and optionally `--public-key`).

## What each check does

Check ids and their order are stable:

| id | Required | Runtime work |
| --- | --- | --- |
| `allowed-bundle` | yes | Load allowed demo bundle; `verify_bundle(&bundle, None)` |
| `blocked-bundle` | yes | Load blocked demo bundle; `verify_bundle(&bundle, None)`; require block outcome and blocked/rolled-back commit |
| `tampered-sample` | yes | Load tampered Lens sample; `verify_bundle(&bundle, None)`; require rejection with named failed checks |
| `composition` | yes | Load allowed bundle; `compose_now` over two copies with `ComposePolicy::default()` |
| `host-confinement` | no (informational) | `qat_aegis::confinement_available()` |

### `allowed-bundle` (required)

**Runs.** Reads `examples/aegis-demo/allowed.aegis.json`, parses an `EffectBundle`, and calls `verify_bundle(&bundle, None)`. With no expected key, verification is **self-consistent**: the proof is checked against the ledger public key embedded in the bundle, and the result says so. No external key is pinned.

**PASS means** `report.valid == true`: every verifier check passed. On the current samples that is 14/14 checks, with `outcome=allow`, `commit=committed`, and 2 effects / 78 B. The detail prints the runtime counts, outcome, commit state, and verification mode.

**What it proves.** The shipped allowed sample still passes the layered verifier: Sijill ledger proof verification, ledger public-key match, schema checks, receipt-id recomputation, tree roots and recomputed diff, policy hash and verdict recomputation, effect root and signed effect nodes, transaction and decision nodes, ledger anchors, and commit consistency.

**What it does not prove.** That the signed ledger key belongs to an independent party you trust (that needs an external pin: `qat aegis verify <bundle> --public-key <hex>`); that the sample covers your workload; that anything was executed while the HUD ran (nothing is); or that an external auditor would accept the evidence.

### `blocked-bundle` (required)

**Runs.** Reads `examples/aegis-demo/blocked.aegis.json` and verifies it with `verify_bundle(&bundle, None)`. It then requires `receipt.decision.outcome == block` and `commit.status` to be `blocked` or `rolled_back`. A valid bundle with an allow outcome, or with a committed/dry-run/failed commit, does not satisfy this check.

**PASS means** the bundle verifies and records both a block verdict and a non-committing commit state. The current sample reports `valid`, `outcome=block`, `commit=rolled_back` with 0 written / 0 deleted, 14/14 verifier checks, and 1 effect / 58 B. The verifier itself enforces that blocked/rolled-back commits report no changed files.

**What it proves.** The shipped blocked sample is still internally consistent and its signed receipt records a block outcome with a commit that did not apply. This is evidence about the sample's recorded transaction.

**What it does not prove.** Anything about the current contents of a real workspace (the HUD does not open, snapshot, or modify one), how a live trial would behave, or that the sample is relevant to your policy. No trial child is launched.

### `tampered-sample` (required)

**Runs.** Reads `docs/wasm/sample-tampered.aegis.json` (the tampered Lens sample) and calls `verify_bundle(&bundle, None)`.

**PASS means** `report.valid == false` **and** at least one verifier check is `ok=false`. The detail names the failed check ids. On the current sample it reports `valid=false` and names `receipt-id`, `effect-root`, `effect-nodes`, and `transaction-node` (4 of 14 checks).

**What it proves.** The Rust verifier rejects this shipped tampered sample and identifies which checks failed — a regression check for tamper detection.

**What it does not prove.** That every possible tampering is detected; that the Wasm or browser Lens verifier behaves identically (the HUD does not run either; see `docs/wasm/` and `docs/aegis.html`); or anything about tampering in your own bundles. This check requires repository assets: if the tampered sample is missing, the row FAILs rather than being skipped, which makes the overall verdict FAIL.

### `composition` (required)

**Runs.** Loads the allowed bundle, labels two in-memory copies (`...allowed.aegis.json#1` and `#2`), and calls the real `compose_now(inputs, &ComposePolicy::default())`.

The expected values are derived at runtime from the loaded allowed receipt, not hard-coded into the pass line:

- decision `allow`
- `counted_transactions == 2`, `ignored_transactions == 0`
- `total_files_changed == 2 × allowed.receipt.effects.len()`
- `total_bytes_changed == 2 × sum(bytes_changed in the allowed receipt)`

On the current samples the allowed receipt has 2 effects / 78 B, so two copies expect 4 effects / 156 B, and the composition check reports the actual result: `decision=allow; 2 transactions counted (0 ignored); 4 effects / 156 B`. The detail also prints the runtime expectation and the policy id (`qat-aegis/composition-default`). If the sample changes, the expected counts follow the loaded receipt and the reported numbers change with it; the check does not pass against a stale constant.

**What it proves.** The real composition path verifies both inputs, counts both committed transactions, aggregates their effects and bytes, and the default composition policy allows the union. The observed values are reported each evaluation.

**What it does not prove.** That the composition report is signed — it is not; see [COMPOSITION.md](COMPOSITION.md) — that a new ledger proof was sealed, that any workspace was changed, or that `ComposePolicy::default()` is appropriate or permissive for your own bundles. Composition currently runs in memory and writes nothing.

### `host-confinement` (informational, not required)

**Runs.** Calls `qat_aegis::confinement_available()` on every evaluation (every frame in live mode). Its latency is the probe's measured milliseconds. The result is also reported as `host.confinement_available` in JSON and in the frame header.

**PASS means** the sandbox capability probe reported a best backend other than unconfined. If it reports no backend, the terminal row is **WARN** (yellow), JSON has `ok: false`, `required: false`, and `summary.informational_failed` increments. The row is informational: it does not change `ok`, the overall verdict, or the exit status.

**What it proves.** Only that, at probe time, QAT's sandbox probe found an OS confinement capability. On Windows the probe creates and removes a throw-away AppContainer profile; live mode repeats that probe on every refresh. On other platforms the probe inspects OS facilities (for example Landlock/seccomp availability on Linux).

**What it does not prove.** That any child process was, would be, or can be confined for a particular task. The HUD launches no child process, runs no trial, and creates no sandbox. `confinement_available()` is a capability probe only; per-child confinement is recorded by an actual Aegis run's receipt. See [SANDBOX.md](SANDBOX.md).

**Why informational.** The four evidence checks verify existing signed artifacts and do not require confinement. The exit code answers "are the shipped evidence checks passing?"; the `host` object and row answer "does this host report a confinement backend for new runs?". If you are deciding whether to run a new confined Aegis trial, read `host.confinement_available` (or the WARN row) separately.

## Overall verdict

The overall verdict is computed only from the four required checks: `ok` is true when all required checks pass, and the summary verdict is `PASS` or `FAIL`. The terminal ends with a line such as:

```text
OVERALL: PASS — required 4/4 passed · informational 1/1 passed
```

If a required check fails, its row is `FAIL` in red, the failed ids are listed in the overall line, and the exit status is 1 after the frame or JSON is printed. If only the host probe fails, the overall line still says `PASS` and notes that the informational result does not change the verdict. In live mode the overall line is recalculated and redrawn every frame; a failing live dashboard keeps running rather than exiting.

## JSON schema

`qat aegis-hud --json` emits one pretty-printed JSON object (schema [`qat-aegis.hud-report/1`]) followed by a newline. It never mixes in color or live control sequences.

```json
{
  "schema": "qat-aegis.hud-report/1",
  "version": "2.5.0",
  "timestamp": "2026-12-27T02:27:07.249Z",
  "ok": true,
  "checks": [
    {
      "id": "allowed-bundle",
      "title": "Allowed demo bundle verifies valid",
      "required": true,
      "ok": true,
      "detail": "valid; verification_mode=self-consistent ...; examples/aegis-demo/allowed.aegis.json",
      "ms": 2
    }
  ],
  "host": { "os": "windows", "arch": "x86_64", "confinement_available": true },
  "summary": {
    "verdict": "PASS",
    "total": 5,
    "passed": 5,
    "failed": 0,
    "required_total": 4,
    "required_passed": 4,
    "required_failed": 0,
    "informational_total": 1,
    "informational_passed": 1,
    "informational_failed": 0
  }
}
```

(The example is abbreviated; a real report has five checks and full detail strings.)

| Field | Meaning |
| --- | --- |
| `schema` | Always `qat-aegis.hud-report/1`. A breaking or semantic schema change would use a new id. |
| `version` | `qat` package version that produced the report. |
| `timestamp` | RFC 3339 UTC timestamp with millisecond precision, taken after the checks complete. |
| `ok` | True exactly when every required check has `ok: true`. Mirrors `summary.verdict == "PASS"`. |
| `checks[]` | In fixed order: `allowed-bundle`, `blocked-bundle`, `tampered-sample`, `composition`, `host-confinement`. |
| `checks[].id` | Stable identifier. |
| `checks[].title` | Human-readable title. |
| `checks[].required` | Whether the check contributes to `ok` and the exit status. |
| `checks[].ok` | Whether the check passed; for `host-confinement`, the capability probe result. |
| `checks[].detail` | Observed values, failure names, and asset path/error; never a fixed success string. |
| `checks[].ms` | Integer wall-clock latency of the check in milliseconds (file load/parse plus verification/composition, or the probe). |
| `host.os`, `host.arch` | `std::env::consts::OS` and `ARCH` of the running host. |
| `host.confinement_available` | Same boolean as the `host-confinement` check `ok`. Capability probe only. |
| `summary.verdict` | `"PASS"` or `"FAIL"`, computed from required checks only. |
| `summary.total/passed/failed` | Counts across all checks, required and informational. |
| `summary.required_total/required_passed/required_failed` | Required-check counts. `ok` is `required_failed == 0`. |
| `summary.informational_total/informational_passed/informational_failed` | Informational-check counts; currently one host probe. |

An informational WARN can therefore coexist with `ok: true` and `summary.verdict: "PASS"`: check `summary.informational_failed` and `host.confinement_available`. Consumers that only care about evidence checks can use `ok`; consumers that need a confinement capability should also read `host.confinement_available`.

## Limits and honest boundaries

- **Local self-check, not an external audit.** The HUD reads files on this machine and calls local verifier/composition functions. It does not contact a network service, an auditor, a transparency log, or a remote attestation service. Its output is unsigned status text/JSON, not new evidence or a proof.
- **Shipped samples, not your evidence.** The fixed checks target the repository's demo bundles and tampered Lens sample. Passing them says the preview's sample evidence still behaves as expected; it says nothing about bundles you produced. Verify your own with `qat aegis verify`.
- **Self-consistent verification.** The allowed and blocked rows call `verify_bundle` with no expected public key. They prove internal consistency under the ledger key embedded in each bundle, not that the key belongs to a party you trust. Pin a key with `qat aegis verify <bundle> --public-key <hex>` when identity matters.
- **Tamper checks require repository assets.** If `docs/wasm/sample-tampered.aegis.json` (or either demo bundle) is missing, the corresponding required row FAILs with an actionable missing-file detail instead of silently skipping. Running from outside the repo or a package without these assets is expected to fail those rows.
- **The tampered row is a detector regression check.** It shows the Rust verifier rejects this particular tampered sample and names the failed checks. It is not a proof that all tampering is detected and does not exercise the Wasm/browser Lens path.
- **No live sandbox child run.** The HUD never snapshots a workspace, spawns a trial command, confines a child, commits files, or rolls anything back. `host-confinement` is a capability probe; it does not claim a child was confined. `qat aegis run` / `qat aegis demo` remain the ways to produce a real transaction, and their receipts carry the per-child confinement result.
- **Composition is in-memory and unsigned.** The composition row recomputes aggregation with `compose_now` over two in-memory copies of the allowed bundle. No files are written and no signed proof is produced; the composition report itself is not signed in this preview.
- **Files come from the first matching root.** Working-directory candidate files take precedence over the checkout used to build the binary. If you run the HUD beside different sample files, it checks those files.
- **Terminal requirements.** Live mode requires stdout to be a TTY that understands ANSI. Redirected output takes the plain single-frame path. Ctrl+C is the default process termination; cursor visibility is restored at the end of each frame, with the mid-draw caveat noted under "Flags and terminal behavior".
- **This is a preview self-check.** It is not a security certification, does not establish that the host is uncompromised, and should not be used as the sole basis for trusting an Aegis deployment.

## Relationship to `qat doctor`

`qat doctor` and `qat aegis-hud` are different self-checks with different scopes:

| | `qat doctor` | `qat aegis-hud` |
| --- | --- | --- |
| Question | Is this machine provisioned for QAT (toolchain, runtime, ledger, optional HUD/Wasm/WSL/TPM)? | Are the shipped Aegis evidence samples still verifiable, is tampering still rejected, does two-copy composition still allow, and is host confinement capability reported? |
| Reads | The default QAT home/runtime (ledger, scope tokens, route), toolchain, hardware, optional attestation probes | Only the three sample bundle files and the sandbox capability probe; it does not open the QAT home or the runtime ledger |
| Required checks | Ledger integrity (`ledger_integrity`); other items are optional and render as WARN | Four Aegis evidence checks; the host probe is optional and renders as WARN when unavailable |
| Side effects | `--fix` may provision safe local directories/target; even without it doctor inspects the host | Read-only for workspace/sample files; on Windows the capability probe creates/removes a throw-away AppContainer profile. It provisions nothing |
| Failure status | Non-zero when a required doctor check fails | Non-zero when a required Aegis evidence check fails; live mode keeps redrawing instead |

Use `qat doctor` to inspect and provision machine/runtime readiness, and `qat aegis-hud` for a live view of the Aegis sample evidence room. Neither replaces the other, and neither is an external audit. Both follow the same pattern of marking optional failures as WARN rather than failing the overall verdict.

## Tests and verification

From the repository root:

```powershell
cargo build -p qat-cli --bin qat
cargo test -p qat-cli --lib
```

The HUD module adds nine unit tests in `crates/qat-cli/src/aegis_hud.rs` covering:

- search-root ordering and deduplication, and cwd-before-executable preference;
- missing assets producing FAIL rows with actionable detail and no panic;
- the real shipped samples passing the required checks with the reported runtime values (composition 4 effects / 156 B, tampered names including `receipt-id`, `effect-root`, `effect-nodes`, `transaction-node`);
- check semantics rejecting the wrong bundle for each claim (for example, an allowed bundle is not a tamper hit; tampered/blocked bundles do not pass composition);
- plain single-frame and live ANSI rendering, color disablement, FAIL/WARN verdicts, cursor hide/show, and the Ctrl+C hint;
- the documented JSON schema keys and summary counts;
- clap parsing of `--once`, `--json`, `--interval-ms`, `--no-color`, defaults, and range rejection.

The tests inject the host capability boolean and launch no sandboxed child. They read the repository sample files and call the real `verify_bundle` and `compose_now` paths. Existing `qat-cli` library tests continue to run alongside them.

For a manual look, run `target\debug\qat.exe aegis-hud --once` and `target\debug\qat.exe aegis-hud --json` from the repository root. A passing run ends with `OVERALL: PASS — required 4/4 passed · informational 1/1 passed`; `--json` exits 0 with `"ok": true`. To see the missing-asset behavior, copy the binary outside the repository and run it there: the four required rows report `missing ...` and the process exits 1.

## Related

- [AEGIS.md](AEGIS.md) — proof-of-effect transactions and bundle verification
- [COMPOSITION.md](COMPOSITION.md) — multi-bundle composition policy and report
- [EVIDENCE_ROOM.md](EVIDENCE_ROOM.md) — offline evidence-room export/verify kit
- [SANDBOX.md](SANDBOX.md) — OS confinement backends and capability probing
- [AEGIS_CLAIMS.md](AEGIS_CLAIMS.md) — what the Aegis preview claims and does not claim
