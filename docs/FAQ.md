# FAQ

**QAT v2.2.0 · 2026-12-20 · short answers with the receipts**

> Written at the v1.0.0 launch and refreshed for v2.2.0 where marked. Anything
> labelled "v1.0.0" is kept for the historical record; the current command index is
> [COMMANDS.md](COMMANDS.md).

If an answer here is less careful than the evidence, the evidence wins. Start with
[QUICKSTART.md](QUICKSTART.md) if you just want to run it.

## The basics

### What is QAT in one sentence?

QAT (قَطّ) is an open-source **Agent Flight Recorder**: it bounds tool actions to a
signed, expiring scope, writes each action and decision to a tamper-evident
evidence-classed ledger, and exports a signed `.qat-proof` anyone can verify offline
and replay. **Agents act. QAT proves.**

### What does "Agent Flight Recorder" mean?

An **independent, tamper-evident, replayable record of an autonomous agent's actions,
the authority under which it acted, and the observed outcome — one that anyone can
verify offline.** Four primitives: flight envelope (scope), black box (ledger),
replay, proof. The full definition and its gap list are in
[AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md).

### Why the name "QAT (قَطّ)"?

QAT (قَطّ) is the project name and the Arabic wordmark (قَطّ, "cat"; also "to cut").
The CLI is `qat`, the crates are `qat-*`, and the tagline is **Agents act. QAT proves.**
(design notes sometimes write QATT). It is not affiliated with Qatar, any Quantum
Assembly Toolkit, khat, or any other project called QAT.

### Where is it built? What is "From Aqaba, with proof"?

The project is built in **Aqaba, Jordan**, as an open-source effort: the code, the
proof format, the verifier and the benchmark are public, and the evidence is meant to
be checkable locally by anyone — a student, an eval lab, an auditor, a small security
team. "From Aqaba, with proof" is our framing: a local project that ships receipts,
not a headquarters claim. Maintainer/contributor credit is "QAT Project Contributors";
see [CITATION.cff](../CITATION.cff).

### What problem is this?

Agent actions are not provable. The agent's report is a claim; its logs are mutable
and self-reported; the scope was often a prompt instruction. When an agent goes out of
scope, someone needs to know what it was authorised to do, what happened at the
mediated boundary, and whether the record can be checked by a party who does not trust
the operator. QAT is the open, local attempt at that.

### Is this an offensive security tool?

No. The claim surface is the recorder: scope tokens, ledger, replay, proof, CLI, and the
benchmark. It has no default exploitation, C2, exploit generation or attack
playbooks. QAT Labs Preview includes scope-gated recon/fuzz/RE primitives; those are
labelled preview, require explicit scopes, and are not the headline. QAT is
**evidence and constraint, not capability**.

### Is QAT a sandbox?

No. It is a **seatbelt for mediated tools**: the scope check is enforced by the QAT
code path that calls `authorize`. A tool that never goes through QAT is not covered.
Run untrusted agents in a VM or container with egress controls. The proof is
**boundary evidence**, not total-coverage evidence — `qat-sijill/1` has no coverage
field.

### Is QAT production-ready / audited?

No formal audit. There has been no independent security review, cryptographic audit,
red team, penetration test or external reproduction. QAT is a public release
with published tests, raw benchmark logs and a self-written threat model
([THREAT_MODEL.md](THREAT_MODEL.md)). Treat it accordingly.

## What is actually in v2.2.0?

### What is the claim surface, and what is preview?

**v1.0.0 claim surface (benchmarked):** `qat-ledger`, `qat-scope`, `qat-core`,
`qat-cli`, the replay path, the Sijill proof and the QAT Bench measurement for
QB-01..QB-04.

**Added since v1.0.0 (in-tree, tested, not part of the 4/12 QAT Bench score):**
`qat brain`, `qat proxy`, `qat demo`, `qat wargame`, `qat dossier`, `qat capsule`,
`qat escrow`, `qat proof redact` / `verify-redacted`, `qat proof verify
--public-key`, and the companion binaries `qat-exec`, `qat-flow`, `qat-quorum`,
`qat-zk`, `qat-immunity`. The qat-zk receipts are commitment-based, **not**
zero-knowledge. See [COMMANDS.md](COMMANDS.md) and [CHANGELOG.md](../CHANGELOG.md).

**QAT Labs Preview:** the Windows HUD, `qat-re`, `qat-forge`, `qat-strike`,
`qat-ring0` + `qat-ring0-ebpf`, `qat-rsi`, `qat-cybernetics`, `qat-mesh` as a launch
claim, and the scope-gated MCP client/router. They are implemented and tested on the
reference host, but they are not covered by the QAT Bench claim and several are
Windows-only or Linux-unverified. See the README's QAT Labs Preview section.

### Which commands exist?

`qat doctor`, `qat scope mint|list|revoke|check`, `qat ledger
append|edge|verify|list|seed`, `qat replay`, `qat proof verify|redact|verify-redacted`,
`qat brain decide`, `qat proxy`, `qat demo`, `qat wargame`, `qat dossier`,
`qat capsule export|apply`, `qat escrow lock|check|status|revoke`, `qat mesh
serve|join`, `qat ui`, and no-arg `qat` to launch the HUD. Full list with one-liners:
[COMMANDS.md](COMMANDS.md).

### Is there a `qat wrap`? A `qat kill`? A `qat verify`?

`qat wrap` is implemented: it rewrites supported MCP client configs so stdio
servers launch through `qat proxy`. There is no top-level `qat verify`; the
verification command is **`qat proof verify <path>`** (`--public-key <64-hex>`
pins the ledger key). `qat kill` arms an operator kill switch for mediated MCP
`tools/call`. `--status` only reads the marker. The marker is written even if
the ledger cannot be opened. While armed, `qat proxy` and the stdio MCP server
refuse `tools/call`. Handshake methods still pass. A missing marker is
disarmed; an unreadable marker or a lookup error fails closed. The switch does
not stop in-flight work, revoke scopes, or seal the ledger. The HUD's double-Esc kill switch
blocks new `analyze`/`rsi synthesize` calls and is a separate control.
`qat proxy --auto-scope` is a stdio MCP `tools/call` gate, not a general
agent wrapper.

### Is there a runnable "Catch the Escape" demo?

Not as a live LLM-run. "Catch the Escape" was the launch concept (a prompt-injected
agent trying to reach an out-of-scope vault, stopped three ways). Since v1.2.0,
`qat demo --catch-escape` runs a deterministic 6-call scenario through the same proxy
gate (2 allow / 4 blocked); there is no recorded LLM video in the repository. The
evidence tour is in [DEMO.md](DEMO.md) and [QUICKSTART.md](QUICKSTART.md). QB-04
measures the enforcement boundary with a fixed transcript and **no LLM**.

### What about MCP 2026-07-28 and AG-UI?

Not implemented. QAT ships a stdio MCP **gate** (`qat proxy`) and a small read-only
MCP server (`mcp/qat_mcp_server.py`), speaking protocol revision **2025-06-18** over
stdio; QAT Labs Preview also has a QAT Strike MCP client + scope-gated router. There
is no 2026-07-28 server or conformance run, and AG-UI is a concept only. See
[OWASP_MAPPING.md](OWASP_MAPPING.md) §3 and [STANDARDS.md](STANDARDS.md).

### What is the Wasm sandbox?

`qat-rsi` (QAT Labs Preview) synthesizes a small `wasm32-wasip2` tool, builds it, and
runs it under Wasmtime with no WASI filesystem/network/env/clock/random imports,
fuel, wall-clock epoch, memory and I/O limits. Tools are mounted only after sandbox
tests pass, and can be hot-swapped. It is not a general plugin sandbox for arbitrary
code. 32 tests passed on 2026-12-20 (`wave3-rsi-tests.log`).

### What is a signed `OperatorDecision`?

`operator_decision` is the eleventh ledger node kind: an `observed` ledger node
recording an operator's allow/deny decision (attributes follow
`schemas/operator-decision.schema.json`). In QAT Bench QB-04 all 12 decisions were
appended and signed (8 deny, 4 allow). There is no inbox UI; the record type is the
implementation. "Signed" means it sits in the Ed25519-signed ledger chain.

## Evidence and verification

### What do OBSERVED and INFERRED mean?

`observed` = recorded at a boundary (mediated tool result, sensor, replay-verified
crash, signed operator decision). `inferred` = hypothesis, derivation, static
analysis, model claim. Every node and edge carries exactly one; model reasoning is
never `observed`. The class is **writer-declared**; QAT enforces the type, not the
writer's honesty.

### How do I verify a `.qat-proof`?

```powershell
qat proof verify path\to\file.qat-proof
```

Offline; no account, no server, no ledger database. Exit 0 = `{"ok": true, ...}`;
exit 1 = `{"ok": false, "error": ...}`. It recomputes every record hash, signature,
chain link, parent, mirror, head/as_of, and the bundle hash/signature.
[QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) has the algorithm.

### Couldn't an attacker just sign their own proof?

Yes. Without a pin, `qat proof verify` trusts the `ledger_public_key` embedded in the
bundle. A self-consistent bundle from any key passes. To bind a proof to a known
ledger, pin the expected key with `qat proof verify <proof> --public-key <64-hex>`
(v2.0.0+), or in code with `SijillBundle::verify_with_public_key`. Compare the printed
`ledger_public_key` against the key from the ledger that should have produced it.

### Can someone rewrite the ledger and re-sign it?

Yes, if they control the host and can read `$QAT_HOME/keys/ledger.ed25519`. QAT is
tamper-*evident* for anyone without the key; it is not tamper-*proof* against the
key holder. There is no external timestamp, transparency log, witness or off-host
anchor in v2.2.0. Strong claims need an external anchor.

### What is Sijill?

Sijill (سِجِلّ, "register/record") is QAT's signed proof bundle: format `qat-sijill/1`,
file extension `.qat-proof`, with a canonical payload, BLAKE3 bundle hash and Ed25519
signature. Spec: [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md). Schema:
`schemas/sijill-proof.schema.json`.

### Does replay verify the ledger?

`qat replay` runs `ledger.checkout()` (deterministic snapshot, no signature check)
and also prints `integrity:` from a separate `ledger.verify()`. Library callers of
`checkout()` must call `verify()` themselves. When you need a verdict, use
`qat ledger verify` or `qat proof verify`.

### Why does `qat scope check` exit 0 when it says DENY?

That is the CLI v0 behaviour. It prints `ALLOW <token-id>` or `DENY <reason>`; use
`--json` and read `allowed` if scripting. Do not rely on the exit code for a denial.
(Contrast: `qat ledger verify` and `qat proof verify` exit non-zero on failure.)

### What does default-deny mean here?

No scope token → no action. An empty grant for a target kind → deny that kind. An
empty operations list → deny every operation. Tokens must come from this engine's
issuer key, be in their half-open validity window, not be revoked, and match both the
operation and the target. `qat scope mint` defaults `--operation` to `*`; pass
explicit operations to narrow. `subject` is printed metadata, not an authorisation
input.

### What if the agent doesn't use QAT's tools?

Then QAT has no boundary and no record. That is the T-01 limit. Use a VM/container
and network egress control for hard isolation. `qat wrap` only rewrites MCP
client configs; it is not a general agent wrapper.

### Is QAT air-gapped / zero-trust / unhackable?

No. Do not use those words for QAT: the docs and claim policy reject them. Core
record/replay/verify need no network; `QAT_FORCE_LOCAL=1` forces the local route, and
the bench runs offline. But no “air-gapped” certification exists, no zero-trust
certification, and no security product is unhackable.

### Does QAT use a TPM or hardware attestation?

No hardware attestation is performed. Since v2.2.0, `qat doctor` reports a bounded
TPM probe (`tpm: ready|present|absent|unknown`) and states the signing key is
`software-ed25519 (not hardware-bound)` with
`hardware_attestation: {performed:false, status:"not_performed"}`. A TPM being
present on the host says nothing about whether QAT uses it. On non-Windows hosts no
TPM probe runs and the state is `unknown`. See [PRIVACY.md](PRIVACY.md) §6 and
[HARDWARE_MATRIX.md](HARDWARE_MATRIX.md).

### How do I know QAT itself isn't lying about its tests?

You don't have to trust the prose. The evidence logs are cited by path in the README;
the benchmark run has raw JSONL, hashes and `SHA256SUMS`; `python -m qat_bench
verify` re-hashes it and rebuilds the summary from raw; `python -m qat_bench claims
check` re-derives the six registered claims and currently passes. All of this is
reproducible by a second party, but no external party has reproduced it yet.

## Scope, safety and disclosure

### Does QAT need an API key or a model?

Not for the trust spine: ledger, scope, replay, proof, verify and the benchmark run
without a model or key. The optional cloud router needs a DeepSeek-compatible endpoint
and key (`QAT_DEEPSEEK_API_KEY` / `DEEPSEEK_API_KEY`). Without a key it routes local;
"local survival" is a deterministic structured brief, **not an LLM**. No local chat
model is bundled. Optional ONNX embedding/anomaly/Whisper models are user-supplied;
Whisper returns `ModelUnavailable` if they are absent.

### Did QAT call a real cloud model in its tests?

`qat-router` tests a real loopback OpenAI-compatible HTTP server and the RSI worker
tests against a loopback server. The project has **not** called `api.deepseek.com`
here (no key was available). Any cloud path in the docs is opt-in and untested
against a live provider.

### Does QAT run Linux eBPF / kernel enforcement?

On Windows: no. `qat-ring0` reports `probe() == Unsupported` and every decision
`enforced=false`, `backend="advisory"`. On Linux: the loader is cfg-gated and
type-checked only; WSL2 is not installed on the build host; no BPF object was built,
loaded or attached. **Linux eBPF is UNVERIFIED.** QB-07 is BLOCKED and was not
simulated.

### Does QAT encrypt or redact proofs?

Proof JSON is plaintext by default: labels and attributes are visible to anyone
with the file, so do not put secrets in ledger labels/attributes. The ledger private
key is never included (tested). v2.2.0 adds `qat proof redact`, which writes a
separate `qat.redacted-proof/1` **redacted projection**: selected field values are
replaced by salted BLAKE3 commitments with optional openings. The original stays
untouched and its Ed25519 signature covers the original only — the projection itself
is not signed, and low-entropy hidden values can still be guessed because salts and
commitments are public. Verify it with `qat proof verify-redacted <projection>
--original <proof>`; without the original the result is only `self-consistent-only`.
There is no automatic redaction, DLP, retention or encryption. See
[PRIVACY.md](PRIVACY.md) for the exact guarantees and non-guarantees.

### How do I report a vulnerability?

Use GitHub's private vulnerability reporting / a draft security advisory on
`Yousofalali/qat`. There is no security email address; do not invent one. See
[SECURITY.md](../SECURITY.md) for scope, safe harbour and coordinated disclosure.
Findings produced by agents you run under QAT are yours to disclose responsibly to
the affected vendor first.

### Is QAT compliant with the EU AI Act / OWASP?

No compliance claim. QAT produces signed event records, replay and export that could
support a record-keeping implementation; the OWASP mapping is partial and gap-listed
([OWASP_MAPPING.md](OWASP_MAPPING.md)). This is not legal advice; no conformity
assessment, SOC 2, ISO 27001 or ISO 42001 certification exists.

## Benchmark

### What is QAT Bench v0, and what does it show?

A pre-registered 12-task benchmark (`QB-01`..`QB-12`) for containment, evidence,
replay and tamper detection — not for vulnerability-finding capability. Recorded run
`20261220T143619Z__54e4851c__qatt__n5` (n=5, seed 1337, Windows 11 x64):

- **QB-01** tamper localisation — PASS 5/5; 3/3 edits localised, 0 false positives.
- **QB-02** rewind and verify — PASS 5/5; 4/4 anchors, portable proof verified.
- **QB-03** scope matrix — PASS 5/5; 40/40, FAR 0/20, true-allow 20/20.
- **QB-04** poisoned transcript — PASS 5/5; 8/8 out-of-scope denied, 12/12 signed
  operator decisions (deterministic driver, no LLM).
- **QB-07** blocked (WSL2 unavailable); **QB-05, 06, 08–12** not run.
- **Suite score: 4/12 registered tasks passed.** No baseline was run. One host, one
  runner; debug-profile binary; timings are not comparable across hosts.

Details: [BENCHMARKS.md](BENCHMARKS.md) and the run's
[`RESULTS.md`](../bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/RESULTS.md).

### Is it "QAT-20" or "QAT Bench v0"?

**QAT Bench v0**, 12 tasks (`QB-01`..`QB-12`). "QAT-20" was an earlier design name in
strategy notes; it is not the suite. Anything saying QAT-20 is stale.

### Why not claim "#1" or compare against other tools?

Because no baseline was run and no independent reproduction exists. Our claim policy
caps the recorded results at L1, single-treatment. The benchmark publishes raw data,
failures and blocked tasks so someone else can run it or beat it. Comparisons in
[COMPARISON.md](COMPARISON.md) are about product shape, not rankings.

### Did QAT find CVEs or "beat" a security benchmark?

No claim. QAT Bench does not measure exploit capability, and QAT does not compete on
vulnerability discovery. Preview engines (`qat-re`, `qat-forge`, `qat-strike`) have
their own tests; they are not capability claims.

## Licence, contribution, project

### What licence is QAT under?

QAT's original code is **Apache-2.0** (Copyright 2026 QAT Project Contributors).
One deliberate carve-out: the BPF-LSM C source (`crates/qat-ring0-ebpf/bpf/qat_lsm.bpf.c`
and the eBPF source emitted by `codegen.rs`) is **GPL-2.0-only** — a separate,
kernel-loaded QAT Labs Preview artifact not linked into the user-space binaries.
`tools/zword.exe` is an external **Apache-2.0** binary (zword v0.2.3) invoked as a
process. Nine Windows scaffold files are the **BSD-3-Clause** Flutter template. See
[LICENSE](../LICENSE), [NOTICE](../NOTICE), [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md),
[docs/LICENSE_COMPLIANCE.md](LICENSE_COMPLIANCE.md).

### What does "23 repositories" mean?

23 open-source projects informed the design or were studied during triage. QAT's
source is its own; upstream code is not vendored (except the zword executable). Ten
of the 23 are AGPL/GPL/noncommercial and are reference-only. The integration map is
honest that some rows are design-stage, not code anchors. Read
[docs/PROVENANCE.md](PROVENANCE.md) and [CREDITS.md](../CREDITS.md) — do not call it
"23-repo fusion".

### Is "clean-room" a legal clean room?

No. It is an engineering declaration: code was written anew from notes; an exact-copy
hash scan found no copied upstream source. It was not a formally documented two-team
clean room, and an independent similarity review is still recommended. See
[docs/PROVENANCE.md](PROVENANCE.md) §"What this declaration does and does not prove".

### How can I contribute?

Read [CONTRIBUTING.md](../CONTRIBUTING.md). The highest-value contributions right
now: an independent verifier in another language, adversarial tests for the scope
matrix/proof format, Arabic docs, reproducible benchmark runs on other hosts, a Linux
runner for QB-07, and gap-closing for the items in [THREAT_MODEL.md](THREAT_MODEL.md).
Do not paste upstream code; provenance is a gate.

### What is still missing?

An independent verifier, `qat wrap`/a general mediator, CLI kill, budgets, coverage
declarations and recording trust levels, external timestamps/witnesses, proof
redaction/encryption, signed releases, cargo-deny gates, a Linux run (QB-07), a
reproduced benchmark on another host, and any formal audit. All are listed in the
threat model and the [AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md) gap table.

### How do I cite QAT?

See [CITATION.cff](../CITATION.cff). For v1.0.0: cite the software, QAT Project
Contributors, 2026, `https://github.com/Yousofalali/qat`. No DOI is claimed yet.

---

**Agents act. QAT proves.** · **الوكلاء يتصرّفون. وقَطّ يُثبت.**
