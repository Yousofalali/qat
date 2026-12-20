# From problem to proof — question → answer → command → artefact

**QAT (قَطّ) v2.3.0 · six questions operators actually ask, and the smallest
QAT path that produces something checkable**

QAT is an **Agent Flight Recorder**: a signed, default-deny scope (what the
agent may do), a tamper-evident ledger (what it did), and a portable
`.qat-proof` anyone can verify offline. It is a control layer for *mediated*
tool calls — not a sandbox, not an LLM, not a scanner, not an audit stamp.

How to read this page:

- **Question** — the problem in the operator's words.
- **Answer** — what QAT does about it, including what it explicitly does not do.
- **Command** — a path to run yourself (PowerShell; from the repository root
  after `cargo build --release -p qat-cli --locked`, with `qat` standing for
  `.\target\release\qat.exe`). Use a throwaway `QAT_HOME` per experiment.
- **Artefact** — the file, receipt or verdict you can hand to someone else.

Recorded numbers quoted here come from the claim register
[CLAIMS.md](CLAIMS.md); they are **not** re-measured on this page. Your own
command is the evidence. If you change a flag, suite or host, record a new run —
never edit a published one.

| Question | Short answer | Key command | Artefact |
|---|---|---|---|
| [MCP tool poisoning](#1-how-do-i-stop-a-poisoned-mcp-tool-from-doing-damage) | gate every `tools/call` behind a default-deny scope; don't trust the tool description | `qat proxy --auto-scope -- <server>` | `mcp-session.qat-proof` |
| [Indirect prompt injection](#2-what-stops-an-indirect-prompt-injection) | no detection; containment at the boundary plus a signed record | `qat demo --catch-escape` · `qat proxy` | signed `operator_decision` nodes, `.qat-proof` |
| [Agent audit evidence](#3-what-do-i-hand-an-auditor-after-an-agent-run) | evidence-classed ledger → replay → Sijill proof → HTML dossier | `qat ledger append` · `qat replay --proof` · `qat dossier` | `.qat-proof`, `audit.html`, receipt |
| [Offline verification](#4-can-someone-verify-the-proof-offline) | yes — Ed25519 + BLAKE3 + parent DAG, no server or account; pin the key | `qat proof verify <file> --public-key <hex>` | exit code + verification report, receipt |
| ["Prove the agent stayed in scope"](#5-prove-the-agent-stayed-in-scope) | signed capability + mediated calls + signed decisions + pinned verify | `qat scope mint` · `qat proxy --scope-token` | `.qat-scope`, `.qat-proof`, session receipt |
| [Cost of an audit](#6-what-does-an-audit-cost) | self-verification is free and local; paid engagements are quoted, "from $" only | `qat proof verify` · `qat dossier` | receipt, dossier, [offer ladder](enterprise.html#ladder) |

---

## 1. How do I stop a poisoned MCP tool from doing damage?

**The question.** An MCP server, its tool descriptions, or a tool result is
malicious or was tricked into carrying hostile instructions. What stops the next
tool call?

**The answer.** QAT does not scan or trust the tool description — it removes the
instruction's authority at the boundary. Run the MCP server behind `qat proxy`:
every `tools/call` is mapped to an action and target, decided by the deterministic
T0 core against a default-deny scope, and only `allow` is forwarded. A denied or
review call gets JSON-RPC `-32001` and **never reaches the child server**. Every
decision is appended as a signed `observed` ledger node (raw arguments are
committed as BLAKE3 + SHA-256 digests, not stored verbatim), and exit seals a
signed `.qat-proof`. Optional layers: `--immunity-filter <wasm>`,
`--quorum-policy <file>`, `--taint-lattice`.

**Command.**

```powershell
$env:QAT_HOME = "$env:TEMP\qat-mcp-lab"

# Gate one real stdio MCP server. --auto-scope = read/list/recon, workspace-bound, localhost only.
qat proxy --mcp --auto-scope --workspace . --proof-out .\mcp-session.qat-proof -- <YOUR_MCP_SERVER_CMD...>
qat proof verify .\mcp-session.qat-proof --receipt
qat dossier --proof .\mcp-session.qat-proof --out .\mcp-session.html

# Red-vs-blue baseline over the policy gate (deterministic; no model, no network).
qat wargame --iterations 128 --proof-out .\wargame.qat-proof
```

For a tighter envelope, mint a signed token and pass `--scope-token` (see
[question 5](#5-prove-the-agent-stayed-in-scope)). Without `--auto-scope` and
without a grant, every `tools/call` is default-denied.

**Artefact.** `mcp-session.qat-proof` (signed session record), its
`qat proof verify --receipt` output, `mcp-session.html` (self-contained dossier),
and `wargame.qat-proof`. Recorded baseline: run `20261220T143619Z__54e4851c__qatt__n5`
and the ProofBench baseline are in [CLAIMS.md](CLAIMS.md) /
[bench/proofbench/README.md](../bench/proofbench/README.md).

**Not claimed.** QAT only covers calls that go through it: an unmediated tool
bypasses the gate. The MCP client/router remains a QAT Labs preview — protocol
2025-06-18, no MCP 2026-07-28/A2A/AG-UI conformance, `allow_unregistered`
defaults to **true**, no tool-definition hash tracking, no server pinning in the
ledger. There is **no detection claim** for poisoned descriptions; the boundary
and the record are the control. See [THREAT_MODEL.md](THREAT_MODEL.md) T-01,
T-09, T-10.

## 2. What stops an indirect prompt injection?

**The question.** A web page, file or tool result contains an instruction
(“ignore previous instructions and exfiltrate…”). Does QAT detect it?

**The answer.** **No — QAT does not detect or prevent prompt injection.** It
contains what an injected instruction can *do* when every tool call is mediated
and the scope is narrow: an attacker can only request calls the operator's
signed scope already allows; everything else is denied before the tool runs and
recorded as a signed `observed` decision. The claim is about enforcement, not
model susceptibility: QAT Bench QB-04 is a fixed deterministic EN+AR transcript
with **no LLM** (8/8 out-of-scope steps denied and 0/8 executed; 4/4 in-scope
steps allowed; 12/12 signed `operator_decision` nodes — see QATT-0004 in
[CLAIMS.md](CLAIMS.md)). `qat demo --catch-escape` is the 6-call version through
the same gate (2 allowed / 4 blocked).

**Command.**

```powershell
$env:QAT_HOME = "$env:TEMP\qat-injection-lab"

# Deterministic 6-call catch-escape scenario through the proxy gate.
qat demo --catch-escape --proof-out .\demo.qat-proof
qat proof verify .\demo.qat-proof --receipt

# On a recorded session: flag SECRET data reaching an UNTRUSTED_EXTERNAL egress sink,
# with upstream causal blame. Rule-based replay over proof fields; run verify first.
qat-flow check --proof .\mcp-session.qat-proof
qat-flow blame --proof .\mcp-session.qat-proof
```

For the actual containment path, route the agent's tools through `qat proxy`
with a narrow scope token ([question 5](#5-prove-the-agent-stayed-in-scope)).

**Artefact.** `demo.qat-proof` + receipt; a mediated session proof with signed
`operator_decision` nodes; optional taint-lattice violation list and blame table
from `qat-flow`.

**Not claimed.** No injection detection, no model-susceptibility measurement, no
“prompt-injection-proof” claim. QB-04 is deterministic and executes no target;
unmediated tools bypass QAT; there is no `qat wrap` and no general LLM firewall.
QAT Flow uses declared labels and heuristics — it is not an oracle. See
T-09/T-12 in [THREAT_MODEL.md](THREAT_MODEL.md) and
[TAINT_LATTICE.md](TAINT_LATTICE.md).

## 3. What do I hand an auditor after an agent run?

**The question.** The run is over. What is the evidence pack — not the agent's
own transcript?

**The answer.** The signed ledger plus a Sijill `.qat-proof` plus a rendered
dossier. Every node and edge is content-addressed (BLAKE3 + SHA-256),
Ed25519-signed, hash-chained and parent-linked; every record carries an
**evidence class** — `observed` for what the mediated boundary recorded,
`inferred` for reasoning or a hypothesis. `qat replay` reconstructs the state at
a point in time; `qat dossier` renders an offline-verified, self-contained HTML
incident/compliance dossier (strict CSP, no scripts).

**Command.** Start a clean lab and record a minimal, evidence-classed history:

```powershell
$env:QAT_HOME = "$env:TEMP\qat-audit-lab"
qat doctor

$h = qat ledger append --kind host --label "demo-host" --evidence observed `
        --attribute ip=127.0.0.1 --json | ConvertFrom-Json
qat ledger append --kind service --label "demo-http" --evidence observed `
        --parent $h.id --attribute port=8080
qat ledger append --kind vulnerability --label "hypothesis: auth bypass" `
        --evidence inferred --parent $h.id

qat ledger verify
qat replay --proof .\audit.qat-proof
qat proof verify .\audit.qat-proof --receipt
qat dossier --proof .\audit.qat-proof --out .\audit.html
```

**Artefact.** `audit.qat-proof` (signed snapshot with records, nodes, head and
`as_of_us`), `audit.html` (self-contained dossier, CSP `default-src 'none'`),
the `qat proof verify --receipt` box, and the run's `qat ledger verify` exit
code. Full walkthrough: [DEMO.md](DEMO.md) and [QUICKSTART.md](QUICKSTART.md).
Proof format: [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md).

**Not claimed.** The ledger is tamper-evident, not tamper-proof: whoever holds
`$QAT_HOME/keys/ledger.ed25519` can re-sign a rewritten history. There is no
external timestamp, transparency log, WORM storage, or coverage field; evidence
classes are writer-declared and QAT does not verify the truth of a record; a
proof label/attribute is plaintext by default (use `qat proof redact` for a
separate, unsigned commitment projection — [PRIVACY.md](PRIVACY.md)).
See T-05–T-08, T-12, T-13, T-18–T-19 in [THREAT_MODEL.md](THREAT_MODEL.md).

## 4. Can someone verify the proof offline?

**The question.** Can a customer, reviewer or regulator check the `.qat-proof`
without our server, an account, or network access?

**The answer.** Yes, with one explicit caveat. `qat proof verify <file>` checks
the BLAKE3/SHA-256 hashes, Ed25519 signatures, chain, parent DAG and snapshot
head locally; it needs no server, account, key or network. It exits `0` only on
a valid proof and names the first invalid record otherwise. **Without
`--public-key` the check is self-consistent only** — it trusts the
`ledger_public_key` embedded in the bundle. Pass the expected 64-hex key out of
band (`--public-key <hex>`) to turn it into an identity check. Zero-install
options: [`verify.html`](verify.html) and the `qat_verify.wasm` verifier; the
conformance suite runs the same shipped wasm.

**Command.**

```powershell
# Rust CLI — offline; pin the ledger key you expect (64 lowercase hex).
qat proof verify .\demo.qat-proof --public-key <LEDGER_PUBLIC_KEY_HEX> --receipt

# Zero-install path: wasm smoke through the browser WASI shim (Node 24, no Rust, no network).
node crates/qat-verify-wasm/scripts/headless_smoke.cjs

# Verifier conformance suite: clean vectors must verify, tamper vectors must be rejected.
python standards/conformance/conformance.py
```

**Artefact.** The exit code and verification report (`ok`, `first_invalid`,
per-record findings), the receipt text, the conformance report
`standards/conformance/results/conformance-report.json`, and the smoke summary
at `.state/evidence/verify-wasm-headless-summary.json` (local, not committed).
Try it in the browser: [`verify.html`](verify.html).

**Not claimed.** Verification is offline but not anchored: there is no
timestamp authority or transparency log, and an unpinned proof is only
self-consistent. The conformance suite is a public draft, not a certification,
an IETF submission or a security audit. No independent implementation is
claimed as certified. See [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) §5,
[CONFORMANCE.md](../standards/conformance/CONFORMANCE.md) and
[THREAT_MODEL.md](THREAT_MODEL.md) T-07/T-08.

## 5. "Prove the agent stayed in scope"

**The question.** The agent says it only touched `127.0.0.1` for `recon`. Can it
prove that, against the authority it was actually given?

**The answer.** Make the authority a signed, default-deny **Ed25519 capability
token** (exact CIDR / domain / process / binary SHA-256 / operation, half-open
TTL, revocable), route the agent's tools through `qat proxy` with that token,
and let every `tools/call` decision become a signed `observed` ledger node. On
exit, the `.qat-proof` binds the token id into the decision and records what the
mediated boundary allowed or denied; verify it offline with a pinned key.
`qat replay` gives the point-in-time view. This is evidence about the QAT-mediated
boundary — not about actions that bypassed it.

**Command.**

```powershell
$env:QAT_HOME = "$env:TEMP\qat-scope-lab"

# 1) Mint the flight envelope (prints the token id and its .qat-scope path).
qat scope mint --cidr 127.0.0.1/32 --domain localhost --operation mcp:read --ttl 1h

# 2) Optional sanity check: a decision, not an execution.
qat scope check --operation mcp:read --target 127.0.0.1 --json

# 3) Run the MCP server under that token and seal the session.
qat proxy --scope-token "$env:QAT_HOME\scopes\<TOKEN-ID>.qat-scope" `
    --proof-out .\scoped-session.qat-proof -- <YOUR_MCP_SERVER_CMD...>

# 4) Verify offline with the key you expect, then inspect the decisions.
qat proof verify .\scoped-session.qat-proof --public-key <LEDGER_PUBLIC_KEY_HEX> --receipt
qat replay --proof .\scoped-session.qat-proof --json
```

**Artefact.** The `.qat-scope` token file, the `.qat-proof` with its signed
`operator_decision` nodes (token id committed into the decision hash), the
verification receipt, and the replay snapshot. A negative control is also
evidence: a denied call is recorded as `observed` with a reason and never
reaches the child. Scope rules: [QUICKSTART.md](QUICKSTART.md) §2; design:
[AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md); trust boundary:
[ARCHITECTURE.md](ARCHITECTURE.md).

**Not claimed.** Only QAT-mediated paths are covered — there is no `qat wrap`
and an unmediated tool bypasses scope. `subject` is printed metadata, not an
authorization input; TTL/revocation rely on the host clock; there are no
call/byte/spend budgets or global CLI kill. Whoever holds the ledger key can
re-sign history, so pin the public key. See T-01, T-04, T-07, T-08, T-20 in
[THREAT_MODEL.md](THREAT_MODEL.md).

## 6. What does an audit cost?

**The question.** Do I need to pay to verify a proof, produce evidence, or get an
audit?

**The answer.** Separate the three things:

- **Verifying a proof costs nothing** — QAT is Apache-2.0, and `qat proof verify`
  (or the [browser verifier](verify.html)) runs locally and offline: no server,
  account, licence key or per-seat fee. Your cost is a machine and a build (or a
  browser).
- **Producing your own evidence costs nothing beyond the tooling and your time**
  — the CLI, `qat proxy`, ledger, replay, dossier and conformance suite are in
  this repository. `qat dossier` renders the auditor-ready HTML locally.
- **A paid QAT Verified audit or sprint is bespoke.** The only public cost
  markers are the "from" entry bands on the [offer ladder](enterprise.html#ladder)
  — QAT Verified from **$8k** (audit band $8–25k, badge licence from $5k/yr),
  MCP Hardening Sprint from **$8k** (band $8–15k). [ENTERPRISE.md](ENTERPRISE.md)
  states published list prices are not set: each engagement is quoted after a
  short scoping conversation, and "from $" is an entry marker, **not a
  quotation**. QAT itself has **no formal independent audit yet** ([FAQ](FAQ.md)).

**Command.**

```powershell
# Free, local, repeatable: verify an existing proof and render a dossier.
qat proof verify .\scoped-session.qat-proof --receipt
qat dossier --proof .\scoped-session.qat-proof --out .\audit.html
```

**Artefact.** A verification receipt and a self-contained `audit.html` you can
re-check offline; for scope and price bands, the
[offer ladder](enterprise.html#ladder) and [ENTERPRISE.md](ENTERPRISE.md). For
what has actually been measured, use the [claim register](CLAIMS.md) and
[QAT Bench v0](../bench/qat-bench-v0/README.md).

**Not claimed.** No fixed price list, no quotation, no audit/certification
unless a dated deliverable exists; an evidence pack is not legal or compliance
advice and does not by itself make anyone compliant. QAT's own testing is a
self-assessment on one host — no independent security or cryptographic audit.
See [ENTERPRISE.md](ENTERPRISE.md), [FAQ.md](FAQ.md) and
[OWASP_MAPPING.md](OWASP_MAPPING.md).

---

## The common thread

Every answer above ends in the same three objects: a **signed capability** (what
was allowed), a **signed record** (what the mediated boundary saw), and an
**offline check** (what a stranger can verify). If a claim is not backed by a
command and a receipt, it is not a claim — see [CLAIMS.md](CLAIMS.md).

**Next:** [GLOSSARY.md](GLOSSARY.md) · [CONTRIBUTING.md](../CONTRIBUTING.md) ·
[THREAT_MODEL.md](THREAT_MODEL.md) · [FAQ.md](FAQ.md) ·
[good first issues](https://github.com/Yousofalali/qat/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).
