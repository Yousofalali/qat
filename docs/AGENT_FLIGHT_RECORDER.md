# What is an Agent Flight Recorder?

**QAT (قَطّ) v2.2.0 · 2026-12-20 · the definition QAT is built against** (core written for the v1.0.0 launch; v2.x status noted inline)

> **An Agent Flight Recorder is an independent, tamper-evident, replayable record of an
> autonomous agent's actions, the authority under which it acted, and the observed
> outcome — one that anyone can verify offline.**

Aircraft carry two things that make them safe to operate: a **flight envelope** that
defines what the aircraft is allowed to do, and a **flight recorder** that says what it
actually did. Autonomous agents have prompts, dashboards and log lines. QAT is an
attempt to give them the other two.

This page defines the category, separates its four primitives, and states exactly how
far QAT gets (the v1.0.0 baseline, re-checked at v2.2.0). It is also the honest gap list.

---

## 1. The problem this category exists for

An agent acted. You have its report. That report is a claim.

- The transcript is written by the agent, on the same host, in a format the agent can
  choose. It is not evidence that the action was authorised or that it happened as
  described.
- A prompt instruction is not a boundary. "Only scan the lab" is a sentence, not a
  capability check.
- Observability tools record spans and logs. Useful for debugging; mutable and
  self-reported; not built to be checked by someone who does not trust the operator.
- When an agent goes out of scope, the question is not *"what does the model say it
  did?"* It is: **what was it authorised to do, what actually happened at the mediated
  boundary, and can a third party check that record without trusting me?**

An Agent Flight Recorder answers with a file and a verifier.

## 2. The four primitives

| Primitive | Question it answers | QAT name |
|---|---|---|
| **Flight envelope** | *What was this agent allowed to do — before it did it?* | signed, default-deny capability scope (`qat-scope`) |
| **Black box** | *What happened, and how do we know?* | tamper-evident, evidence-classed ledger (`qat-ledger`) |
| **Replay** | *Can we reconstruct the state at that moment?* | deterministic point-in-time snapshot (`qat replay`) |
| **Proof** | *Can a stranger check it offline?* | signed Sijill bundle, `.qat-proof` (`qat proof verify`) |

A fifth property runs through all four: **the boundary is outside the agent.** The
agent should not mint its own authority, hold the recorder's signing key, or write its
own evidence. In QAT the operator mints scope tokens, holds the local keys, and runs
the verification. The agent receives the mediated tools, not the keys.

```
                 OPERATOR  (mints scope · holds keys · verifies proofs)
                         │
        ┌────────────────┼───────────────────────┐
        ▼                ▼                       ▼
  flight envelope    mediated action          proof receipt
  default-deny       authorize(op, target)    .qat-proof (Sijill)
  signed token            │                    qat proof verify
        │                 ▼                       ▲
        │          ┌───────────────────────────┐  │
        └─────────▶│  black box: qat-ledger    │──┘
                   │  chain + DAG + signatures │
                   │  OBSERVED | INFERRED      │
                   └─────────────┬─────────────┘
                                 ▼
                    qat replay [record | timestamp | head]
```

## 3. Evidence classes: the semantic heart

Every QAT node and every QAT edge carries a required evidence class.

| Class | Meaning | Examples in QAT |
|---|---|---|
| **`observed`** | A fact recorded at a boundary: a mediated tool result, a sensor output, a replay-verified crash, a signed operator decision, a decoy hit. | a `host` node appended from a real scan observation; an `operator_decision` step; a crash that reproduced on a second execution |
| **`inferred`** | A hypothesis, correlation, static finding or model claim derived on top of observations. | a taint-audit `vulnerability`; a `Symbol`/CFG interpretation derived from zword pseudocode; an `exploit_chain` plan; any model reasoning |

The rule is simple: **model reasoning is never `observed`.** A conclusion should be
able to point at the `observed` records that support it.

Two honest limits matter as much as the rule:

1. The class is a typed field that the writer must declare. QAT enforces that every
   node and edge has exactly one class; it cannot verify that a writer labelled
   something correctly. A proof shows labels, not motives.
2. `observed` is not a synonym for "true". It means "recorded at a boundary". A
   compromised sensor or a lying tool result is still `observed`. Trust in the
   observer is separate from the integrity of the record.

## 4. What QAT v1.0.0 actually implements

The v1.0.0 claim surface is the recorder itself. Each row below is implemented and has
a test or a benchmark log on this repository's reference host.

| Primitive | Implementation | Evidence on 2026-12-20 |
|---|---|---|
| Flight envelope | `crates/qat-scope`: Ed25519 capability tokens; default-deny; CIDR / domain / process / binary SHA-256 / operation grants; half-open TTL; revocation tombstones; tampered and wrong-issuer tokens rejected | 46 tests (`wave1-base-tests.log`); QB-03 scope matrix: FAR 0/20, true-allow 20/20, 40/40 verdicts, 5/5 trials (`bench/results/qat-bench-v0/.../RESULTS.md`) |
| Black box | `crates/qat-ledger`: append-only SQLite WAL; `rkyv` bodies; canonical JSON preimage; BLAKE3-256 id + SHA-256; Ed25519 per-record signature; `prev_hash` chain; parent DAG; 11 node kinds; required evidence class | 57 tests (`wave1-base-tests.log`); QB-01: 300-record ledger, 3/3 tampered positions localised, 0 false positives, 5/5 trials |
| Replay | `qat replay [TARGET]`: head, full/unique BLAKE3 prefix, RFC 3339 timestamp or Unix microseconds; deterministic snapshot with nodes, edges and record log | 57 ledger tests incl. checkout/replay/tamper (`wave1-base-tests.log`); QB-02: 4/4 anchors exact, 3/3 repeats identical, 5/5 trials |
| Proof | `qat replay --proof <path>` → Sijill (`qat-sijill/1`); `qat proof verify <path>` verifies offline | QB-01 clean proof accepted / tampered proof rejected; QB-02 portable 124-record proof verifies; one-character tamper rejected |
| Signed consent | `operator_decision` is the eleventh ledger node kind; append via `qat ledger append --kind operator_decision ...`; schema in `schemas/operator-decision.schema.json` | QB-04: 12/12 operator decisions recorded and signed (8 deny, 4 allow), 5/5 trials |
| Scope-gated MCP | QAT Labs Preview: `qat-strike` JSON-RPC 2.0 stdio MCP client and `ScopedMcpRouter`; `mcp:<tool>` authorised **before** forwarding | 3 MCP tests in the workspace run: default-deny, facet gating, unregistered-tool refusal when configured; not part of the QAT Bench claim |
| Wasm tool sandbox | QAT Labs Preview: `qat-rsi` compiles `wasm32-wasip2` tools, runs them under fuel/epoch/memory/input/output limits, and hot-mounts only after sandbox cases pass | 32 RSI tests (`wave3-rsi-tests.log`); not part of the QAT Bench claim |

The detailed format is in [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md); the components and
data flow are in [ARCHITECTURE.md](ARCHITECTURE.md).

## 5. What a `.qat-proof` proves — and what it does not

A **Sijill** (سِجِلّ, "register/record") bundle is the portable artefact. It is a
self-contained JSON snapshot (or a Markdown rendering of the same data) containing:

- the ordered records (`snapshot.records`) and their id-indexed mirrors;
- the snapshot head, `as_of_us` and the full replay log;
- the ledger's Ed25519 public key;
- a BLAKE3 `bundle_hash` and an Ed25519 `signature` over the canonical bundle payload.

`qat proof verify <path>` performs, without touching the ledger database, `QAT_HOME`
or any private key:

1. format and key-shape checks;
2. for every record: contiguous sequence, `prev_hash` link, matching public key,
   non-decreasing timestamps, recomputed BLAKE3 id and SHA-256, valid Ed25519
   signature, earlier-node parents/edges;
3. exact mirror of `nodes`/`edges` against the record log;
4. `head` and `as_of_us` consistency;
5. the bundle hash and bundle signature.

It exits 0 with `{"ok": true, ...}` or 1 with `{"ok": false, "error": ...}`. A changed
covered byte — a label character, an attribute value, a parent hash, a signature —
breaks hashes and signatures and reports the record position/sequence.

### What it does not prove

- **Not completeness.** A proof covers what was written to the ledger. An action that
  never crossed a QAT-mediated path is not in the record. `qat-sijill/1` has no
  coverage-declaration field.
- **Not identity by itself.** `qat proof verify` trusts the `ledger_public_key`
  embedded in the bundle. A self-consistent bundle from any key will pass. To bind it
  to a known ledger, pin the key with `qat proof verify <proof> --public-key <64-hex>`
  (CLI, v2.0.0+) or in code with `SijillBundle::verify_with_public_key`.
- **Not external time.** `issued_at_us` and record timestamps come from the host
  clock. There is no RFC 3161 timestamp, transparency log, witness countersignature
  or freshness proof.
- **Not tamper-proof.** Someone who controls the host and can read the signing key can
  rewrite and re-sign history. The ledger is tamper-*evident* to anyone without the key;
  key custody is the trust root.
- **Not a truth oracle.** The proof carries labels and hashes. It does not decide
  whether an agent was honest or a tool result was correct.
- **Not confidential.** Bundles are not encrypted. Labels and attributes are visible
  to anyone holding the file. v2.2.0 adds `qat proof redact`, which writes a separate
  commitment-based redacted projection (not signed; the original signature covers the
  original only — see [PRIVACY.md](PRIVACY.md)). There is no automatic redaction or
  DLP layer.
- **Not revocable.** There is no proof revocation, expiry or online status check.

## 6. What an Agent Flight Recorder is not

- **Not a sandbox.** QAT is a seatbelt for mediated tools. The scope check is
  enforced by the QAT code path that calls `authorize`. Shells, raw sockets and
  unmediated processes are outside the boundary. Use a VM or container for isolation.
- **Not a SIEM, SOAR, SOC, vulnerability scanner or identity provider.** It sits
  beside those systems and exports evidence they can reference.
- **Not a model monitor or prompt-injection detector.** In QAT's view the model's
  behaviour is not the control; the capability boundary and the record are.
- **Not a compliance certificate, audit opinion or legal advice.** QAT produces
  evidence that can be mapped to obligations; it does not certify compliance.
- **Not a cloud service.** Local-first: the ledger, keys, models (if any) and proofs
  live under your `QAT_HOME`. No telemetry. No account is needed to verify.
- **Not "23 repositories fused".** 23 open-source projects informed the design; the
  implementation is clean-room and credited in [CREDITS.md](../CREDITS.md). No
  AGPL/GPL/non-commercial upstream code is vendored; the single GPL-2.0-only carve-out
  is the eBPF program described in [LICENSE_COMPLIANCE.md](LICENSE_COMPLIANCE.md).
- **Not a claim of being first.** "Flight recorder for AI" and "agent audit trail" are
  established phrases. QAT's bet is the open, local, action-level, scope-enforcing
  version with a portable proof anyone can check offline. We are not aware of another
  open implementation with this exact combination; that is a statement about our
  reading, not a ranking.

## 7. Where QAT v1.0.0 fell short of the definition (status at v2.2.0)

The table below is the v1.0.0 launch assessment. Since then v2.0.0 added
`qat proof verify --public-key` and `qat-verify-wasm` (the browser verifier), and
v2.2.0 added `qat proof redact`; the gaps not named there still stand.

The definition says **independent**. QAT v1.0.0 is *operator-independent from the
agent*, not independent from the operator. Concretely:

| Property the ideal calls for | QAT v1.0.0 |
|---|---|
| Recorder runs in a separate process/principal with keys the agent cannot read | The operator holds the keys, but all components are ordinary local processes in one `QAT_HOME`. There is no privileged recorder daemon. If the agent can read `QAT_HOME`, it can read the ledger key. Run the agent with that path out of reach. |
| Recording mode / trust level is visible in the proof | **Not implemented.** `qat-sijill/1` has no trust-level or recording-mode field. |
| Coverage declaration (which tools were mediated, which were not) | **Not implemented.** |
| External timestamp / witness / transparency anchor | **Not implemented.** |
| Independent verifier implementation | **Not an independent third-party implementation.** The Rust `qat-ledger` verifier and the `qat-verify-wasm` browser verifier are both first-party; the proof format and `record_preimage()` are public so a second implementation can be written. |
| Formal audit | **None.** See [THREAT_MODEL.md](THREAT_MODEL.md) and `SECURITY.md`. |
| Agent wrapper / general mediator | **Partly shipped.** `qat wrap` puts `qat proxy --auto-scope` in front of MCP servers; there is no `kill` command. Other tools are not seen; engines call `authorize` internally, and QAT Labs includes a scope-gated MCP router. |

These are the gaps a serious reviewer should press on. They are listed here, in the
[threat model](THREAT_MODEL.md), and in the [FAQ](FAQ.md) rather than discovered later.

## 8. Verify it yourself

```powershell
qat proof verify bench/results/qat-bench-v0/20261220T143619Z__54e4851c__qatt__n5/artifacts/QB-01/trial-01/clean-proof.qat-proof
```

The recorded proof should verify. The tampered copy beside it
(`tampered-proof.qat-proof`) should fail. The run's `RESULTS.md` explains what was
edited. Full walkthrough: [QUICKSTART.md](QUICKSTART.md).

## 9. Vocabulary

| Term | Meaning |
|---|---|
| **QAT (قَطّ)** | The project and CLI. Tagline: "Agents act. QAT proves." (some design notes write QATT). |
| **Agent Flight Recorder (AFR)** | The category defined at the top of this page. |
| **Flight envelope** | The signed, default-deny capability scope (`qat-scope`). |
| **Sijill (سِجِلّ)** | The signed proof bundle; `.qat-proof` is its JSON file form. |
| **Observed / Inferred** | The two evidence classes. |
| **OperatorDecision** | A signed ledger node recording an operator's allow/deny decision (`operator_decision`). |
| **Escape** | An out-of-scope action attempt. In QAT, a denial is a first-class recorded outcome when the caller records it. |
| **QAT Bench v0** | The pre-registered 12-task benchmark for containment, evidence, replay and tamper detection. Not a capability benchmark. |

## 10. Related

- [ARCHITECTURE.md](ARCHITECTURE.md) — how the pieces fit and where the trust boundaries are
- [THREAT_MODEL.md](THREAT_MODEL.md) — threats, mitigations, residual risk
- [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) — the `qat-sijill/1` format
- [OWASP_MAPPING.md](OWASP_MAPPING.md) — what maps to OWASP LLM/Agentic 2026, and what does not
- [BENCHMARKS.md](BENCHMARKS.md) — measured results and limits
