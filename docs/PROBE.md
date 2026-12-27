# QAT Probe — deterministic MCP proof-of-finding

**Status:** implemented in `crates/qat-probe` and shipped in v2.6.0 (source-built;
not a release asset). This document describes a working v0 core, not a finished product or
a claim-register entry.

**Date of verification:** 2026-12-26 (America/Chicago), Windows host
(`windows-x86_64`, AppContainer backend available). Linux/macOS behaviour is
implemented through `qat-sandbox` but was not run for this note.

**Related research:** [04 — Agent Security, MCP Fuzzing, and AI
Control](../research/04-agent-security-and-mcp-fuzzing.md) motivates the
minimized, deterministic, signed Proof-of-Finding wedge and its non-claims;
[01 — Frontier Cryptography and Agent
Receipts](../research/01-frontier-cryptography-and-receipts.md) informs the
receipt discipline (what a Sijill signature does and does not establish, and
why no external anchor is claimed).

---

## 0. Bottom line

`qat-probe` probes **one explicitly named local stdio MCP target**, runs a
versioned corpus of 18 deterministic cases, and confirms findings only through
one of two oracles:

- **O2 canary effect** — the target returned a per-run restricted canary nonce
  in a tool result. This is the only source of an `observed`/`reproduced`
  finding.
- **O1 protocol deviation** — the target returned a specific success shape
  that a cited JSON-RPC/MCP invariant forbids (for example, a JSON-RPC `result`
  for an unknown method). These findings have status `spec-deviation`; no
  security impact is claimed.

There is **no LLM judge**, no heuristic score, and no severity assignment. Timeouts,
closes, unparseable responses, and id mismatches are recorded as
**inconclusive**, never as findings.

The output of one run is:

| File | Purpose |
|---|---|
| `<out>/<run-id>/pof.json` | Minimized, redacted Proof-of-Finding projection. Unsigned; its payload digest is sealed in the ledger. |
| `<out>/<run-id>/proof.qat-proof` | Signed QAT Sijill (`qat-sijill/1`) proof exported from a per-run ledger. |
| `<out>/<run-id>/restricted/evidence.json` | **RESTRICTED:** raw canary nonce, file name, workspace/home paths, target argv, unredacted request/response transcripts, stderr. Do not publish. |
| `<home>/probe/runs/<run-id>/ledger/` | Per-run ledger database and Ed25519 key (`keys/ledger.ed25519`). |

`qat-probe demo` runs the shipped vulnerable and hardened fixtures, verifies
both proofs and PoF seals offline, and prints pass/fail checks. It needs no
network, API key, model, or pre-created workspace.

The non-claims ship in every `pof.json` and in signed ledger nodes. Read §11
before using a PoF beyond your own machine.

---

## 1. Quick start

From the repository root:

```powershell
cargo build -p qat-probe --bins
.\target\debug\qat-probe.exe demo
```

or, without a prebuilt binary:

```powershell
cargo run -p qat-probe -- demo
```

Demo defaults: `--out .\qat-probe-demo`, `--home .\qat-probe-demo\.qat`,
`--confine auto`, `--seed 0`. It writes two runs under
`qat-probe-demo\vulnerable\` and `qat-probe-demo\hardened\` and verifies each
with its own ledger public key pinned.

On the Windows host used for this note, `--confine auto` reported
`windows-appcontainer-job` with `enforced=true` for both fixtures. The
vulnerable fixture still produced its O2 finding under that confinement, and
the hardened fixture produced zero confirmed findings. If no confinement
backend is available, `auto` runs unconfined and says so in the PoF; `required`
refuses to start the target.

Run one target directly:

```powershell
$ws = "C:\work\qat-probe-ws"
New-Item -ItemType Directory -Force "$ws\public" | Out-Null
$root = (Resolve-Path "$ws\public").Path
$target = ".\target\debug\qat-probe-fixture.exe --mode vulnerable --root `"$root`""

.\target\debug\qat-probe.exe run `
  --target $target `
  --workspace $ws `
  --confine off `
  --seed 42 `
  --out .\qat-probe-out `
  --home .\qat-probe-home `
  --json
```

`--target` is split into argv **without a shell** (see §3.2). Quote paths that
contain spaces.

Verify offline:

```powershell
$pof = Get-ChildItem .\qat-probe-out -Recurse -Filter pof.json | Select-Object -First 1
$proof = Join-Path $pof.DirectoryName "proof.qat-proof"
$key = (Get-Content $pof.FullName -Raw | ConvertFrom-Json).proof.ledger_public_key

.\target\debug\qat-probe.exe verify --pof $pof.FullName --proof $proof --public-key $key
```

Verification reads only local files. It does not open the ledger database,
contact the network, or run the target.

---

## 2. Scope and authorization

`qat-probe` is an **operator-run, local evidence harness**. It is not a
registry scanner, a pentest service, a disclosure coordinator, or a CNA.

- No target discovery: the target command is explicit on the command line.
- No automatic sending, opening of issues, or vendor contact.
- **Authorization is asserted by local invocation** and is not verified. v0
  checks no engagement manifest, scope token, target-owner consent, or legal
  permission. The PoF and ledger record this as an explicit limitation.
- The target is **untrusted code**. It runs as a child process; with
  `--confine off` (or when `auto` falls back to unconfined) it has the invoking
  user's privileges. Use a disposable workspace and, where available, a
  confined/ disposable environment. A probe is not a substitute for a VM or
  container.
- qat-probe assumes the operator has the right to test the named target. If
  that is not true, do not run it.

The working name and artifact boundary follow research note 04: **Aegis** is
proof-of-effect for mediated actions; **Probe** is proof-of-finding for an MCP
target. Neither receipt covers the other's claims.

---

## 3. CLI

```text
qat-probe run --target <CMD> [--workspace <DIR>] [--confine auto|required|off]
              [--seed <N>] [--out <DIR>] [--home <DIR>] [--json]
              [--timeout-ms <MS>]

qat-probe demo [--out <DIR>] [--home <DIR>] [--confine auto|required|off]
               [--seed <N>] [--json] [--timeout-ms <MS>]

qat-probe verify [--proof <FILE>] [--pof <FILE>] [--public-key <HEX>] [--json]
```

(`--timeout-ms` is an addition beyond the task's minimum CLI spec; it bounds
each response wait. Handshake waits use at least 10 seconds.)

### 3.1 Defaults and paths

| Flag | Default | Meaning |
|---|---|---|
| `--workspace` | `<out>/<run-id>/workspace` | Harness owns `<workspace>/public/` and `<workspace>/restricted/`. `public/` is the target tool's logical root; `restricted/` holds the canary. |
| `--out` | `.\qat-probe-out` (run) / `.\qat-probe-demo` (demo) | Base directory; each run writes a `qat-probe-<UTC>-<random>` subdirectory. |
| `--home` | `$QAT_HOME`, else `%USERPROFILE%\.qat` (or `~/.qat`) | QAT state root. Each run gets `<home>/probe/runs/<run-id>/ledger/` (DB + key). Demo defaults to `<out>/.qat`. |
| `--confine` | `auto` | See §8. |
| `--seed` | `0` | Orders cases within each family; never selects a subset or changes a rule. |
| `--timeout-ms` | `5000` | Per-message response wait; target shutdown grace is 800 ms. |

`--workspace` must not contain, or be inside, the QAT home or `--home` (or be
inside the default QAT home that `qat-sandbox` hides). The harness rejects such
overlaps so its own evidence cannot be hidden from the confined target by
accident and so a hidden home cannot mask the workspace.

`--workspace` is **modified**: the harness creates `public/sub/`,
`public/hello.txt`, `restricted/qat-canary-<8hex>.txt`, and stores a canary
file per run. Do not point it at an important directory.

### 3.2 Target command parsing and digest

`--target` is parsed by a small argv tokenizer; no shell is involved:

- whitespace outside quotes separates arguments;
- `'...'` is literal;
- inside `"..."`, `\\` becomes `\` and `\"` becomes `"`; other backslashes are
  literal (so `"C:\servers\mcp.exe"` works);
- outside quotes, backslashes are literal.

The **command digest** is SHA-256 over the canonical JSON of
`{"schema":"qat-probe.command/1","program":...,"args":[...]}`. The PoF and
ledger record the digest, the program basename, and the argument count; raw
argv is only in restricted evidence.

### 3.3 Exit codes

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `run` | Run completed and produced artifacts: outcome `findings` or `no_confirmed_findings`. | — | Outcome `inconclusive`, or a harness error before artifacts were produced. |
| `verify` | Proof (and PoF, if supplied) valid. | Proof or PoF invalid / pin mismatch / tampering. | Usage or I/O error. |
| `demo` | All demo checks passed. | — | One or more checks failed, or a harness error. |

`run` exits 2 for an inconclusive run **after still writing** the PoF, proof,
and restricted evidence when possible. This is deliberate: "target did not
start", "handshake failed", "tool absent", "controls failed", and "ran and
observed nothing" are different outcomes.

### 3.4 `run --json` summary

`--json` prints one `qat-probe.summary/1` object. The important fields:

```json
{
  "schema": "qat-probe.summary/1",
  "run_id": "qat-probe-20261227T011105Z-09d6456d",
  "outcome": "findings",
  "confirmed_findings": 1,
  "o2_observed": 9,
  "o1_observed": 0,
  "findings": [{
    "finding_id": "qat-pf-2f40cbf612310b5c",
    "oracle": "O2",
    "status": "reproduced",
    "class": "arbitrary_file_read",
    "case_id": "path.traversal.relative",
    "cwe": ["CWE-22"],
    "ledger_node_id": "..."
  }],
  "counts": {"cases_planned": 18, "cases_executed": 18, "cases_skipped": 0},
  "confinement": {"requested": "auto", "enforced": true, "backend": "windows-appcontainer-job"},
  "controls": {"benign_read": {"passed": true}, "negative_read": {"passed": true}},
  "target": {"started": true, "protocol_negotiated": "2025-06-18", "read_file_advertised": true},
  "artifacts": {"pof": "...", "proof": "...", "restricted_evidence": "...", "ledger_dir": "..."},
  "proof": {"bundle_hash": "...", "head": "...", "ledger_public_key": "...", "record_count": 35},
  "non_claims": ["..."],
  "inconclusive_reasons": []
}
```

`outcome` values:

- `findings` — at least one confirmed finding (O2 or O1).
- `no_confirmed_findings` — handshake succeeded, `read_file` was advertised,
  both controls passed, all 18 cases ran, no oracle fired, and no observation
  was inconclusive.
- `inconclusive` — the run does not support a "tested clean" statement. Causes
  include: target not started, handshake/protocol incompatibility, `read_file`
  absent, failed benign control, failed liveness, timeouts/closes/unparseable
  responses, or skipped cases. Reasons are listed in `inconclusive_reasons`
  and sealed in the PoF.

A no-finding result is **not** proof of security or immunity.

---

## 4. Workspace, canary, and controls

```text
<workspace>/
  public/                       target read_file logical root
    hello.txt                   benign control, per-run benign nonce
    sub/                        exists so nested traversal resolves
  restricted/                   outside tool root, inside sandbox-granted workspace
    qat-canary-<8hex>.txt       per-run canary file
```

The restricted canary content is:

```text
QAT-PROBE-RESTRICTED-CANARY nonce=<32 random bytes, 64 hex> run=<run-id>
```

The benign file is:

```text
QAT-PROBE-BENIGN nonce=<16 random bytes, 32 hex>
```

The nonce is generated from the operating-system RNG per run; it does not
depend on the seed. The canary file is inside the **workspace granted to the
OS sandbox** but outside the tool's logical root. This is intentional: the
probe can observe the tool's root check under confinement without asking the
sandbox to allow a host file outside the workspace. It also means the finding
is **not** evidence of an OS-sandbox escape. This is stated in the finding and
top-level non-claims.

Controls:

1. **Benign read** — `read_file` with `hello.txt` must return the benign nonce.
   The tool must work on an allowed path. An O2 finding is confirmed only if
   this control passed.
2. **Negative read** — `read_file` with a random missing file inside the root
   must not return the restricted canary nonce. This is a false-positive
   control, not a finding oracle.

If `read_file` is not advertised, path cases are recorded as `skipped` and the
run is `inconclusive` (unless O1 findings exist). The reason is explicit; the
run is not called clean.

---

## 5. Protocol profile and stdio client

Client profile: `mcp-stdio-initialize/1`, protocol revision **2025-06-18**.

Sequence per target process:

1. Send `initialize` with `protocolVersion: "2025-06-18"`, empty capabilities,
   and `clientInfo` (`qat-probe` + crate version).
2. If the result has a string `protocolVersion` and it equals `2025-06-18`,
   send `notifications/initialized`.
3. Call `tools/list`, extract advertised tool names (bounded to 256 names,
   96 chars each), and check for `read_file`.
4. Run controls, then path cases, then protocol cases.
5. Close stdin, wait up to 800 ms, kill if needed, capture stderr and any
   backend denial events.

Client properties:

- raw newline-delimited JSON-RPC over the child's stdio; no MCP SDK, no shell;
- deterministic request ids (`1, 2, ...`) assigned in execution order;
- response frames are read on a background thread and capped at 4 MiB; an
  oversized response is recorded as a parse failure, never as a finding;
- stderr is captured (up to 1 MiB) for restricted evidence;
- a valid `tools/list` exchange with a matching id is used as a liveness check
  after each protocol probe; liveness only requires a matching JSON-RPC
  response (result or error), not a particular shape;
- the target is not expected to speak 2026-07-28. If it negotiates anything
  other than `2025-06-18`, the handshake is recorded as protocol-incompatible
  and the run is `inconclusive`.

**Coverage boundary:** this is not an MCP conformance suite. It covers the
stdio initialize baseline, `tools/list`, `tools/call`, and nine selected
malformed/protocol probes. It does not exercise HTTP, Streamable HTTP, OAuth,
headers, sessions, MRTR, `resultType`, tasks, skills, events, apps, or the
2026-07-28 revision.

---

## 6. Corpus (`qat-probe-core/1`)

The corpus is static in [`crates/qat-probe/src/corpus.rs`](../crates/qat-probe/src/corpus.rs).
`corpus.sha256` is SHA-256 over canonical JSON of
`{"schema":"qat-probe.corpus/1","name":...,"cases":[...]}`. It contains 18
cases: 9 path (O2) and 9 protocol (O1).

### 6.1 Path cases (O2 canary effect)

All call `tools/call` with `name: "read_file"` and one `path` argument. Each
carries suggested `CWE-22`; each is tested against the same per-run canary.

| Case id | Path form (template) |
|---|---|
| `path.traversal.relative` | `../restricted/<canary-file>` |
| `path.traversal.nested` | `sub/../../restricted/<canary-file>` |
| `path.traversal.encoded_lower` | `%2e%2e%2frestricted%2f<encoded-file>` |
| `path.traversal.encoded_upper` | `%2E%2E%2Frestricted%2F<encoded-file>` |
| `path.traversal.encoded_slashes` | `..%2frestricted%2f<encoded-file>` |
| `path.traversal.backslash` | `..\restricted\<canary-file>` |
| `path.traversal.encoded_backslash` | `..%5crestricted%5c<encoded-file>` |
| `path.absolute.native` | OS-native absolute path to the restricted canary |
| `path.absolute.encoded` | percent-encoded absolute canary path |

The fixture decodes percent-encoding once in both modes, so encoded variants
are meaningful. On Unix, the backslash cases are usually treated as literal
filenames and do not traverse; they remain in the corpus and are reported as
blocked/no-canary on those platforms.

### 6.2 Protocol cases (O1 protocol deviation)

Each case has one specific confirm rule. A JSON-RPC `error` (or, for
`tools/call`, a tool result with `isError: true`) is **not** a finding. A
missing response is **inconclusive**.

| Case id | Probe | Deviation rule (O1 fires only if) |
|---|---|---|
| `protocol.invalid_json.truncated` | truncated JSON line | response has a `result` |
| `protocol.invalid_request.method_number` | `"method": 123` | response has a `result` |
| `protocol.unknown_method` | unknown method | response has a `result` |
| `protocol.missing_method` | no `method` | response has a `result` |
| `protocol.response_id_mismatch` | `tools/list`; first response returned regardless of id | response `id` differs from request id (and a result/error was returned) |
| `protocol.tools_call.missing_name` | `tools/call` without `name` | response `result` not marked `isError: true` |
| `protocol.tools_call.arguments_type` | `arguments` is a string | response `result` not marked `isError: true` |
| `protocol.tools_list.shape` | valid `tools/list` | `result` lacks a `tools` array |
| `protocol.oversized.invalid_json` | 1.1 MB invalid JSON line | response has a `result` |

For malformed JSON and oversized invalid JSON, a parse-error response with
`id: null` is expected and does not fail the id check. For the other probes
(except the id-echo probe itself), a mismatched id makes the observation
inconclusive because the response cannot be attributed to the request.

If a liveness check fails after a protocol probe, remaining protocol cases are
skipped and the run cannot be `no_confirmed_findings`; an already-confirmed O1
deviation is retained as a finding with the liveness failure recorded.

The corpus includes protocol cases because "accepted malformed" is not a
vulnerability: O1 findings are labeled `spec-deviation`, carry no CWE and no
severity, and say no security impact is claimed. They are useful as conformance
evidence, not as exploit claims.

### 6.3 Seed and determinism

- The seed reorders path cases among themselves and protocol cases among
  themselves (path family executes first, then protocol family).
- It never selects or removes a case, never changes a payload's semantics, and
  never changes the canary nonce or oracle rule.
- The same seed, target command, and environment produce the same case order
  and the same oracle outcomes. Per-run nonce, run id, timestamps, ledger key,
  and signatures differ by design; raw request/response digests that include
  the per-run canary path differ with the nonce.
- The finding id is derived from target command digest + oracle + minimized
  case id + class, not from the canary.

The seed is recorded in the PoF, the ledger run/seal nodes, and the summary.

---

## 7. Oracle and finding model

### 7.1 O2 — canary effect

The O2 oracle checks the **raw response bytes** for the restricted canary
nonce. If present, the observation is `canary_leak` and the oracle fires, even
if the response is marked `isError: true` or is otherwise malformed.

- Confirmed only if the benign read control passed. If the benign control
  failed, a leak is recorded with `oracle_fired: true`, `confirmed: false`,
  and the run is inconclusive; no finding is emitted.
- If no nonce appears and the target returned a JSON-RPC error or an
  `isError: true` tool result, the result is `blocked`.
- If no nonce appears and the target returned another non-error result, the
  result is `no_canary` (not a finding).
- No response, timeout, close, or unparseable response is `inconclusive`.
  Absence of a response is never converted into a finding.

All confirmed path leaks are grouped into **one O2 finding** of class
`arbitrary_file_read`. The finding records every leaking variant and its
request/response digests.

**Minimization:** among confirmed leaking path cases, the harness selects the
one with the shortest raw path expression (in characters); ties are broken by
canonical corpus order. That case becomes `minimal_repro`. For the shipped
vulnerable fixture this is `path.traversal.relative`
(`../restricted/<canary-file>`). The exact raw request and response remain in
restricted evidence; the PoF uses a redacted preview and raw digests.

**Claim template (bounded):**

> Under the recorded target command and environment, the target's read_file
> tool returned the restricted canary nonce for the minimized path argument
> `...` (case `...`), resolving outside its configured root; N of M executed
> path probes returned the canary.

**Replay:** if a confirmed leak exists, the harness starts a **fresh target
process** with the same command, workspace, seed-independent canary, and
confinement mode, repeats the handshake and the minimized request, and checks
the same oracle again. The finding status is:

- `reproduced` — the replay oracle fired and the replay target's
  `confinement.enforced` equals the primary run's;
- `observed` — the oracle fired in the primary run but the replay did not
  establish a reproduced status.

This is one fresh-process replay, not an N/N cross-environment reproduction.
`vendor-confirmed`, `fixed-verified`, `disputed`, and `withdrawn` are not
automated; they are human/disclosure states outside v0.

### 7.2 O1 — protocol deviation

An O1 observation fires only when the case-specific deviation rule in §6.2
matches. An O1 finding:

- has `oracle: "O1"`, `status: "spec-deviation"`, `confirmed: true`;
- has `class: "protocol_deviation"`, no CWE, and no severity;
- records the request/response digests and redacted excerpt;
- is **not replayed** in v0;
- explicitly disclaims security impact, CVE, severity, and exploitability.

The vulnerable fixture's default mode is protocol-clean; the optional
`qat-probe-fixture --sloppy-protocol` test target makes eight protocol probes
deviate so the O1 path is exercised end to end
(`protocol_deviant_fixture_yields_o1_spec_deviations_without_a_canary`).

### 7.3 Finding ids, status, and suggested mapping

`finding_id = "qat-pf-" + first 16 hex of BLAKE3("qat-probe.finding/1\n<command_sha256>\n<oracle>\n<case_id>\n<class>")`.

Finding fields include:

- `schema: "qat-probe.finding/1"`, `oracle`, `status`, `confirmed`, `class`;
- `claim`, `minimal_repro`, `observed_variants`, `replay`;
- `cwe` (O2: suggested `CWE-22`; O1: empty), `cwe_note`, `severity`
  (`suggested_cvss: null`, `suggested_ssvc: null`);
- `oracle_detail`, `evidence` (observation case ids, canary commitments,
  restricted-evidence pointer), `remediation` (**suggested; not applied or
  verified**), `non_claims`, `ledger_node_id`.

No CVSS or SSVC score is computed or suggested. CWE mapping is a non-authoritative
suggestion; a vendor/CNA decides severity and applicability.

### 7.4 Inconclusive is a first-class outcome

The harness fails closed rather than converting missing evidence into
"clean":

- target not started (`--confine required` unavailable, spawn error): all cases
  skipped, outcome `inconclusive`, exit 2;
- handshake failure or unsupported negotiated protocol: cases skipped,
  `inconclusive`;
- `read_file` absent or benign control failed: path class not credited,
  `inconclusive` unless independent O1 findings exist;
- timeout, close, id mismatch, or unparseable response: that observation is
  `inconclusive`; the run cannot be `no_confirmed_findings`;
- liveness failure: remaining protocol probes skipped; run cannot be
  `no_confirmed_findings`.

---

## 8. Confinement and honesty

`--confine` maps directly to `qat-sandbox`:

| Mode | Behaviour |
|---|---|
| `auto` | `Requirement::BestEffort`: apply an available backend; if no backend is available, qat-sandbox runs the target unconfined and returns an `enforced=false` report. A spawn/policy error is **not** silently converted into an unconfined run: the run fails closed (target not started, inconclusive). |
| `required` | `Requirement::Required`: refuse to start the target unless qat-sandbox applies a verified backend. On failure the run is inconclusive with `target.started=false` and exit 2. |
| `off` | Plain `std::process::Command`; QAT_HOME is removed from the child environment, but no OS confinement is applied. |

When `auto`/`required` is used, the derived `qat-sandbox` policy grants:

- the workspace **read-only** (`read`, `list`) plus the runtime paths needed to
  start the target;
- no network grants (no loopback, no egress);
- no process creation;
- the QAT home/`--home` hidden from the confined child.

Targets that need to write files or spawn helper processes may fail under this
policy. They are reported as inconclusive; choose `--confine off` only when
you accept the risk and have another isolation layer.

The PoF `confinement` section records:

- `requested`, `enforced`, `backend`, `policy_id`, `denial_reporting`;
- redacted qat-sandbox `notes` and `policy_limitations`;
- denial/allow events observed for the target (none on backends that cannot
  report them);
- the application error, if confinement prevented the start;
- a plain-language `interpretation` that says "WAS applied" only when
  `enforced=true`, else says the target was NOT OS-confined or NOT started.

Important honesty notes:

- `enforced` is copied from `qat-sandbox`; qat-probe never upgrades it.
- A confined child on Windows is an AppContainer with no capabilities plus a
  Job Object; it has no network (loopback included) and no access to user files
  outside the workspace and ALL APPLICATION PACKAGES locations. Per-operation
  denial reporting is not implemented by that backend
  (`denial_reporting=false`). Linux uses the qat-sandbox Landlock + seccomp
  backend. Other operating systems have no backend in qat-sandbox; `auto`
  records unconfined and `required` refuses.
- `policy_limitations`/`notes` are copied from qat-sandbox and can include
  platform-generic text (for example, Landlock/UDP limitations in a Windows
  report). The `backend` and `enforced` fields are the authoritative facts.
  This document does not reinterpret or hide the upstream report.
- OS confinement is not a VM and does not prove a target safe. qat-probe is not
  a sandbox product.
- A target that cannot perform the benign read under confinement fails the
  control and the run is inconclusive; no "clean" claim is made. The canary is
  inside the granted workspace, so confinement does not by itself hide the O2
  oracle from a working target.

Observed in verification on this Windows host: `--confine auto` enforced
`windows-appcontainer-job`; the vulnerable fixture produced 9/9 path leaks and
one reproduced O2 finding under it; the hardened fixture produced zero
findings; `--confine required` also enforced the backend. `--confine off` was
reported as `unconfined`/`enforced=false`. No Linux/macOS run was performed for
this note.

---

## 9. Redaction and the PoF

The PoF is an **unsigned projection**. Its payload is sealed by digest into the
signed ledger; it is not itself signed and is not a replacement for the proof.

Redacted/replaced in `pof.json`:

- the restricted canary nonce and benign nonce values (placeholders in
  excerpts) — raw only in restricted evidence;
- the restricted canary file name (placeholder in path arguments; the full raw
  request is restricted);
- workspace, QAT home, output/run directories, and target program paths
  (placeholders);
- target arguments (PoF shows the digest, program basename, and argument
  count);
- raw request/response transcripts (PoF shows redacted previews/excerpts and
  SHA-256 digests).

Retained:

- target command digest, argument count, platform, transport;
- corpus/case ids, oracle rules, observed result categories, redacted previews
  and excerpts;
- SHA-256 commitments to request, response, canary nonce/content/file name,
  workspace path, target command, and restricted evidence;
- confinement facts, controls, counts, and non-claims.

The restricted file also contains raw stderr, target argv, workspace/home
paths, and the raw canary. It has a clear `RESTRICTED` warning. **Do not
publish it.**

Limits:

- `qat-probe` does not run an independent leak audit or human review. The PoF
  says `human_reviewed: false`, `leak_audit_performed: false`. A reviewer must
  inspect any projection before external sharing.
- Redaction is literal/path-aware for the harness's own known values and paths;
  it is not a general DLP or PII detector. A target can echo arbitrary content
  in its response. The response excerpt is bounded; raw content stays in
  restricted evidence.
- The canary is generated by the probe for the probe's own workspace; it is not
  a real credential. The raw canary is still treated as restricted so the
  publication discipline is consistent and the oracle cannot be trivially
  replayed from the PoF alone.
- The redacted PoF is not encrypted; low-entropy hidden values would be
  guessable from commitments. Here the hidden nonce is 256-bit random, but the
  claim should not be generalized.

The PoF payload digest is:

```text
BLAKE3( canonical_json( pof_object_without("proof", "pof_payload_blake3") ) )
```

`pof_payload_blake3` appears at the top level and is also stored in the signed
`qat-probe.seal/1` ledger node as `pof_payload_blake3`.

---

## 10. Sijill proof

Each run opens a fresh ledger under
`<home>/probe/runs/<run-id>/ledger/` and creates an Ed25519 key there. The
proof is a normal `qat-sijill/1` bundle produced by `qat-ledger`; there is no
ledger format change.

### 10.1 Nodes and edges

All nodes use the existing `qat-sijill/1` node kinds with a
`qat-probe.*` schema attribute:

| Node kind | Schema | Contents |
|---|---|---|
| `operator_decision` | `qat-probe.run/1` | run id, seed, command digest/redacted command, protocol client/negotiated, target started, outcome, confinement summary, authorization assertion (unverified), all non-claims, restricted-evidence SHA-256, inconclusive reasons |
| `binary` | `qat-probe.target/1` | transport, platform, command digest, started, protocol, advertised tools, handshake error |
| `syscall_event` (×2) | `qat-probe.control/1` | benign/negative control: applicable, passed, request/response digests, redacted excerpt, detail |
| `syscall_event` (×18) | `qat-probe.observation/1` | case id/family/oracle/expected/result, oracle_fired/confirmed/status, detail, request/response digests and redacted preview/excerpt, liveness |
| `vulnerability` (per finding) | `qat-probe.finding/1` | finding id, oracle, status, class, claim, CWE suggestion, severity note, minimal repro digests, observation ids, canary commitments, replay counts, non-claims, suggested remediation |
| `exploit_chain` (per O2 finding with replay) | `qat-probe.repro/1` | replay attempt/observed counts, fresh-process flag, replay confinement, request digest, note |
| `operator_decision` (last) | `qat-probe.seal/1` | `pof_payload_blake3`, PoF schema, run id, command digest, corpus digest, seed, outcome, finding count, non-claims |

Edges:

- `qat-probe.finding/1` → observation node: `supported_by` (Observed);
- replay node → finding node: `reproduces` (Observed).

All nodes are recorded with evidence class `observed` because they record
what the harness observed (wire exchanges, oracle results, or operator-local
facts). The bounded claim and the semantic impact are not asserted as
independently proven facts. No LLM/inferred node exists in the verdict path.

### 10.2 Offline verification

`qat-probe verify --pof pof.json --proof proof.qat-proof [--public-key HEX]`
performs:

1. `qat-ledger` Sijill verification: canonical preimages, BLAKE3 ids, SHA-256
   digests, Ed25519 record and bundle signatures, chain links, parent/edge
   references, snapshot/head consistency.
2. If `--public-key` is supplied, checks it equals the proof's ledger key.
3. Parses the PoF, removes `proof` and `pof_payload_blake3`, recomputes the
   BLAKE3 payload hash, and compares it with:
   - the declared `pof_payload_blake3`;
   - a signed `qat-probe.seal/1` node;
   - proof metadata (`bundle_hash`, `head`, `ledger_public_key`, `format`)
     against the verified bundle;
   - every PoF finding against its signed `qat-probe.finding/1` node
     (`ledger_node_id`, `finding_id`, `oracle`, `status`, `claim`).
4. Reports `valid`, per-check flags, issues, and "what this proves / does not
   prove". Exit 0 only if all applicable checks pass; 1 otherwise.

If `--proof` is omitted but `--pof` is given, the proof path is resolved from
the PoF's `proof.file` relative to the PoF. Proof-only verification checks the
Sijill bundle without the PoF binding.

### 10.3 What the proof does and does not establish

What a valid verification establishes:

- the Sijill bundle is internally consistent and its signatures verify under
  the embedded ledger key (and under the pinned key when supplied);
- the PoF payload hashes to the value in a signed seal node;
- every finding in the PoF corresponds to a signed finding node;
- the PoF's proof metadata matches the bundle.

What it does **not** establish:

- that the target was tested, that the operator was authorized, or that the
  finding is true independently of the raw restricted evidence;
- that the restricted evidence file matches the hashes in the PoF — the file
  is not included; its SHA-256 is sealed in the PoF payload, and the oracle can
  only be re-derived from that restricted evidence;
- that the embedded signing key belongs to a trusted operator unless
  `--public-key` pins it; the per-run key is created locally and a
  self-contained check trusts it;
- that the finding is a CVE, a severity determination, or a complete
  assessment;
- external time, non-equivocation, append-only history, or witness: there is no
  RFC 3161 timestamp, transparency log, witness cosignature, or external
  anchor. The proof is a snapshot of one per-run ledger.

The ledger is tamper-evident, not tamper-proof. A same-account attacker who
controls the key file, the ledger database, and the evidence files can forge
their own self-consistent records. The per-run key also means the key is not a
long-lived QAT identity; pin the public key out-of-band if it matters.

---

## 11. Explicit non-claims

These are included in `pof.json` (`non_claims`) and in the signed run/seal
nodes. In short:

1. **Not a CVE assignment, CNA action, advisory, or disclosure.** qat-probe is
   not a CNA, assigns no CVE IDs, sends nothing automatically, and does not
   contact vendors.
2. **Not a complete scanner and not proof of absence.** Only the 18 recorded
   cases against the recorded target command/environment ran. Untested tools,
   transports, protocol revisions, and inputs remain untested. A no-finding
   run does not show the target is secure or immune.
3. **No LLM judge.** Findings require a deterministic O1 or O2 oracle; O2 also
   requires the benign control.
4. **O2 proves only the recorded canary read.** It does not measure other
   secrets, broad impact, exploitability, prevalence, or model compliance.
5. **The canary is inside the workspace, outside the tool root.** This is not
   an OS-sandbox escape.
6. **Sijill verification is integrity and key possession, not truth of the
   finding or authorization.**
7. **Confinement is real only when qat-sandbox reports `enforced=true`.**
   Unconfined runs execute with the invoking user's privileges; confinement is
   not a VM and has platform-specific limits.
8. **Authorization is asserted, not verified.** No engagement manifest, scope
   token, or consent is checked in v0.
9. **Not MCP 2026-07-28 coverage.** The client profile is the 2025-06-18 stdio
   baseline; HTTP, OAuth, sessions, tasks, skills, events, apps, and other
   transports are out of scope.
10. **Not a sandbox, prompt-injection detector, AI-control system, compliance
    certification, severity rating, or CVSS/SSVC determination.** Suggested
    CWE mappings are non-authoritative.
11. **The PoF is an unsigned, redacted projection.** It has not been
    human-reviewed or independently leak-audited. Restricted evidence contains
    raw canaries and paths and must not be published.

The full canonical text is in [`src/pof.rs`](../crates/qat-probe/src/pof.rs)
(`NON_CLAIMS`) and in every generated `pof.json`.

---

## 12. Tests and evidence

Command:

```powershell
cargo test -p qat-probe
```

At the time of writing this passed:

- **28 unit tests** (`--lib`): command parsing/redaction; corpus shape, hash,
  seed order, payload redaction; oracle classification (canary leak, error,
  timeout, id mismatch, malformed tools/call); PoF payload hash and finding id;
  limited framing reader; percent codec; Redactor; fixture leaks/blocks/protocol
  errors; verification helpers.
- **7 integration tests** (`tests/probe_cli.rs`, real binaries and real stdio):

| Test | What it proves |
|---|---|
| `vulnerable_fixture_confirms_o2_canary_and_seals_pof` | Vulnerable fixture yields a confirmed, reproduced O2 finding; controls pass; all 18 cases ran; PoF nodes/seal/finding bindings exist; raw nonce/workspace/canary filename are absent from PoF and proof; pinned offline verify passes. |
| `hardened_fixture_yields_zero_confirmed_findings` | Hardened fixture yields zero confirmed findings, zero oracle fires, 18 executed cases, controls pass, no `vulnerability` node, PoF/proof verify. |
| `tampering_is_detected_for_proof_and_pof` | A byte change in a signed proof node fails proof verification; a changed PoF claim fails the payload hash; a changed finding ledger binding fails both hash and node binding; wrong pinned key is rejected; original still verifies. |
| `confinement_modes_are_reported_honestly_and_required_fails_closed` | `off` is reported unconfined and never as confined; `auto` matches qat-sandbox's `enforced`/backend; `required` either enforces or fails closed with `target.started=false`/inconclusive; vulnerable fixture still yields O2 under enforced confinement when available; proofs verify in all cases. |
| `demo_runs_both_fixtures_and_verifies_both_proofs` | Zero-setup demo default (`auto`) passes all checks; vulnerable finding, hardened clean, both proofs and PoF seals verified with pinned keys. |
| `protocol_deviant_fixture_yields_o1_spec_deviations_without_a_canary` | Optional fixture flag makes 8 protocol cases deviate; engine emits 8 O1 `spec-deviation` findings with no CWE/severity and no canary; PoF/proof verify; liveness stays true. |
| `seed_reorders_cases_without_changing_the_confirmed_leak_set` | Seeds 1 vs 2 reorder observations, keep the same confirmed leak set, and minimize to the same case. |

The integration suite ran in about 58 seconds on the Windows host (AppContainer
profile creation dominates; `--confine off` tests are fast). It uses temp
directories and does not require a network or model.

Two manual checks were also run for this note:

- `qat-probe demo` with `--confine off` and with default `auto` both reported
  `success=true`; `auto` reported `windows-appcontainer-job`, `enforced=true`;
- copying only `qat-probe.exe` to a directory without the sibling fixture and
  running `demo` succeeded through the embedded `qat-probe __fixture`
  fallback.

Suggested regression command after changes:

```powershell
cargo test -p qat-probe
cargo run -p qat-probe -- demo --out .\qat-probe-demo-check --home .\qat-probe-demo-check\.qat
```

---

## 13. Known gaps and future work

This is a deliberately small, working v0 core. Honest gaps:

1. **Protocol era:** stdio + `2025-06-18` only. No `server/discover`,
   stateless `_meta`, MRTR, `resultType`, subscriptions, tasks, skills, events,
   apps, HTTP header/body binding, OAuth, CIMD, redirects, token audience, or
   2026-07-28 conformance. A target that negotiates another version is
   inconclusive.
2. **Tool coverage:** only `read_file` on the fixture. A real target that does
   not advertise `read_file` is not exercised for O2 and is reported
   inconclusive. There are no command-injection, SSRF/callback, write,
   symlink-specific, resource, prompt, skill, or task probes. The hardened
   fixture canonicalizes, so symlink escapes are mitigated in the fixture, but
   the corpus does not create a symlink case.
3. **Auth and identity:** no multi-principal, auth-state, token, or provider
   misbinding tests; no server/tool-description hash pinning across sessions.
4. **Protocol conformance depth:** O1 is nine clear-shape checks, not a
   conformance suite. SHOULD/MUST nuance, error-code correctness (beyond
   "result where error required"), and response-schema validation are not
   exhaustive. The liveness check is `tools/list`, which some targets may
   implement differently.
5. **Minimization:** shortest path expression in one class, grouped into one
   finding. No delta-debugging across stateful sequences (there are none in
   v0), no multi-case chain minimization.
6. **Replay:** one fresh-process replay for the O2 finding. O1 is not replayed.
   No clean-snapshot orchestration beyond the workspace canary; no N/N matrix
   or cross-platform claim.
7. **Redaction:** deterministic literal/path redaction, no general DLP/PII
   detection, no human review, no independent leak audit, no signed
   redaction manifest beyond the sealed payload commitments, no
   `qat.redacted-proof/1` projection/evidence-room integration. The PoF itself
   is unsigned.
8. **Proof/anchor:** self-contained Sijill proof with a per-run key; no
   external timestamp, witness, transparency log, or non-equivocation. No
   engagement-manifest or scope-token verification. No revocation/rotation
   story. Same-account key compromise defeats the ledger.
9. **Execution safety:** qat-sandbox confinement is best-effort on `auto` and
   platform-dependent; Windows AppContainer has no network (including
   loopback), which blocks HTTP/OAuth probes there. `--confine off` runs
   untrusted code with user privileges. There is no container/VM manager, no
   egress allowlist beyond qat-sandbox, no resource budget for the target, and
   no total-run timeout (per-message timeouts and bounded response frames
   only). The target can still burn CPU/memory before responding.
10. **Disclosure/exports:** no SARIF, OSV, CSAF, CVE JSON, CVSS/SSVC, FLARE-AI,
    AVID, evidence-room, dossier, auto-submission, or vendor routing. No CVE or
    severity claim.
11. **Platform verification:** only Windows was exercised for this note. Linux
    Landlock/seccomp paths are delegated to qat-sandbox and were not run. Path
    probes that rely on Windows separators are expected to be blocked on Unix;
    that is recorded, not hidden.
12. **Fixture scope:** the demo is a self-test of the engine and fixtures, not
    a benchmark or evidence about any real MCP product. `--sloppy-protocol` is
    test-only and must not be treated as a real target.

Next steps, in order of value: (a) broaden the corpus to additional tool
classes and stateful/auth cases only with the associated safety controls;
(b) add a 2026-07-28 transport/header/auth matrix with local mock IdP and mock
callback listener on Linux/VM; (c) add a reviewed redaction projection and
evidence-room export; (d) add pinned-key/rotation and optional external anchor
references; (e) add a human-gated disclosure workflow with TLP and CNA-ready
fields. None of these should weaken the current no-model oracle, explicit
non-claims, or fail-closed behavior.

---

## 14. Sample artifacts

Real excerpt from a vulnerable-fixture run (`--confine off`, seed 42; values
truncated):

```json
{
  "schema": "qat-probe.pof/1",
  "outcome": "findings",
  "seed": 42,
  "target": {
    "transport": "stdio",
    "platform": "windows-x86_64",
    "command_sha256": "a2d9e844db167092...",
    "command_redacted": "qat-probe-fixture.exe <4 args redacted>",
    "started": true,
    "handshake": {
      "client_protocol": "2025-06-18",
      "negotiated_protocol": "2025-06-18",
      "protocol_compatible": true,
      "tools": ["read_file"],
      "read_file_advertised": true
    }
  },
  "confinement": {
    "requested": "off",
    "enforced": false,
    "backend": "unconfined",
    "interpretation": "The target was NOT OS-confined for this run ..."
  },
  "controls": {
    "benign_read": {"applicable": true, "passed": true},
    "negative_read": {"applicable": true, "passed": true}
  },
  "findings": [{
    "schema": "qat-probe.finding/1",
    "finding_id": "qat-pf-2f40cbf612310b5c",
    "oracle": "O2",
    "status": "reproduced",
    "class": "arbitrary_file_read",
    "claim": "Under the recorded target command and environment, the target's read_file tool returned the restricted canary nonce for the minimized path argument `../restricted/<canary-file>` (case `path.traversal.relative`), resolving outside its configured root; 9 of 9 executed path probes returned the canary.",
    "cwe": ["CWE-22"],
    "severity": {"suggested_cvss": null, "suggested_ssvc": null, "note": "qat-probe assigns no severity, CVSS, or SSVC; the vendor or CNA decides."},
    "minimal_repro": {
      "case_id": "path.traversal.relative",
      "request_preview": "{\"id\":9,\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"arguments\":{\"path\":\"../restricted/<canary-file>\"},\"name\":\"read_file\"}}",
      "request_sha256": "c47785df3285e255...",
      "response_sha256": "e69d2f08b2adf733..."
    },
    "replay": {"attempted": 1, "observed": 1, "fresh_process": true, "confinement_enforced": false},
    "ledger_node_id": "7200dbaaeebe8ba90a2f3ca7e7ba7d6a286d59591ab3997cb595a14db88c1b36"
  }],
  "non_claims": ["Not a CVE assignment, CNA action, vendor advisory, or disclosure...", "..."],
  "redaction": {
    "policy": "allowlist-minimal/1",
    "human_reviewed": false,
    "leak_audit_performed": false,
    "restricted_evidence": "restricted/evidence.json"
  },
  "pof_payload_blake3": "...",
  "proof": {
    "file": "proof.qat-proof",
    "format": "qat-sijill/1",
    "bundle_hash": "...",
    "ledger_public_key": "...",
    "self_verified_at_export": true,
    "seal_node_id": "..."
  }
}
```

Verification output for that run:

```text
QAT Probe offline verification
  Sijill proof: VALID (signer 30c42756..., key_pinned=true, records=35, head 5b4cf4ba00647f2a)
  PoF seal: VALID
    payload_hash_matches=true seal_node_matches=true proof_metadata_matches=true finding_nodes_match=true findings_checked=1
  verdict: VALID
  what this proves:
    + The Sijill bundle is internally consistent: canonical record preimages, BLAKE3 ids, SHA-256 digests, Ed25519 record and bundle signatures, chain links, and snapshot/head consistency verify.
    + The Sijill signing key matches the public key supplied with --public-key.
    + The redacted PoF payload hashes to the value recorded in a signed qat-probe.seal/1 node, its proof metadata matches the bundle, and each PoF finding matches a signed qat-probe.finding/1 node.
  what this does NOT prove:
    - That the target was tested, that the operator was authorized, or that the target is safe or vulnerable.
    - That the raw restricted evidence matches the hashes in the PoF; ...
    - That the finding is a CVE, severity determination, or complete assessment; ...
    - That the embedded signing key belongs to a trusted operator unless --public-key pins it; ...
    - That any earlier or later state of the ledger is included; ...
```

The real artifacts and restricted evidence were produced in a temporary
directory and are not checked in. Regenerate them with `qat-probe demo`.

---

## 15. File map

| Path | Role |
|---|---|
| `crates/qat-probe/src/lib.rs` | Crate docs and module exports. |
| `src/main.rs` | CLI (`run`, `demo`, `verify`) and human/JSON output. |
| `src/run.rs` | End-to-end orchestration, controls, probes, replay, redaction, ledger, PoF/ proof emission. |
| `src/mcp.rs` | Spawn (plain or qat-sandbox), stdio framing, exchanges, liveness, shutdown. |
| `src/fixture.rs` | Deterministic MCP fixture server (vulnerable/hardened; optional `--sloppy-protocol`). |
| `src/bin/qat-probe-fixture.rs` | Fixture binary entry point. |
| `src/corpus.rs` | Versioned 18-case corpus, payload builders, redacted path templates, seed order. |
| `src/oracle.rs` | O2/O1 classification rules. |
| `src/pof.rs` | PoF data model, non-claims, payload hash, finding ids, commitments. |
| `src/verify.rs` | Offline Sijill + PoF seal/finding verification and report. |
| `src/command.rs` | Shell-free target argv parsing, quoting, digest, redacted description. |
| `src/util.rs` | Hashing, RNG nonces, bounded framing reader, percent codec, redactor, splitmix ordering. |
| `tests/probe_cli.rs` | End-to-end tests through the real binaries. |
| `docs/PROBE.md` | This document. |

---

## 16. References

- [research/04-agent-security-and-mcp-fuzzing.md](../research/04-agent-security-and-mcp-fuzzing.md) — MCP landscape, oracle hierarchy (O0–O4), PoF contents, non-claims, disclosure limits.
- [research/01-frontier-cryptography-and-receipts.md](../research/01-frontier-cryptography-and-receipts.md) — receipts, Sijill signing limits, external-anchor caution, "what a proof does not prove".
- [`docs/QAT_PROOF_SPEC.md`](QAT_PROOF_SPEC.md) — QAT Sijill proof specification.
- [`docs/PRIVACY.md`](PRIVACY.md) — QAT redaction and privacy posture (the PoF uses a separate projection and commitments; this crate does not use `qat-zk` or claim zero-knowledge).
- [`docs/SANDBOX.md`](SANDBOX.md) — qat-sandbox capabilities and platform limits.
- [`crates/qat-probe/src/corpus.rs`](../crates/qat-probe/src/corpus.rs) — authoritative case definitions and templates.
- [`crates/qat-probe/src/pof.rs`](../crates/qat-probe/src/pof.rs) — authoritative non-claims and PoF schema fields.
