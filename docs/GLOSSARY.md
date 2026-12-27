# Glossary

**QAT (قَطّ) · the vocabulary used in the docs, CLI and HUD (v2.3.0)**

Each entry is a one- or two-sentence definition plus a link to the document that
owns it. Where a term names a limit or a preview, the limit is part of the
definition. For "which command do I run for this problem?", see
[PROBLEM_SOLUTIONS.md](PROBLEM_SOLUTIONS.md); for how to contribute, see
[CONTRIBUTING.md](../CONTRIBUTING.md).

## Agent Flight Recorder

An independent, tamper-evident, replayable record of an autonomous agent's
actions, the authority under which it acted, and the observed outcome — one that
anyone can verify offline. QAT is an implementation of this category: a signed
flight envelope (`qat-scope`), an evidence-classed ledger (`qat-ledger`),
deterministic replay, and a portable proof.
Read: [docs/AGENT_FLIGHT_RECORDER.md](AGENT_FLIGHT_RECORDER.md) ·
[README](../README.md).

## .qat-proof / Sijill

A **Sijill** (سِجِلّ, "register/record") is a portable, signed JSON snapshot of a
ledger at a point in time, in the `qat-sijill/1` format; a `.qat-proof` is its
file extension. Export one with `qat replay --proof <path>` and check it offline
with `qat proof verify <path>`.
Read: [docs/QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) ·
[JSON Schema](../schemas/sijill-proof.schema.json) ·
[the Sijill wire spec](specs/README.md).

## THE RELIEF

The spatial HUD: a stylised volumetric elevation of Aqaba's coastline and Petra's
canyons, with subsea-to-kernel execution filaments (cyan nominal, crimson blocked,
platinum observed), a Sijill Merkle-DAG time-travel scrubber and an ESC ×2 kill
switch. Every filament and proof seal is driven by the runtime snapshot, and the
canvas is labelled a schematic; the command-line verdict remains the evidence.
Read: [README — The Windows HUD](../README.md#the-windows-hud) ·
[HUD captures](assets/hud/).

## QAT Verified

QAT's evidence-audit and certification track: an evidence audit plus a
conformance pack for an agent or MCP server, a dossier a buyer can re-verify
offline, and a badge licence tied to the audited build (the published ladder is
Recorded → Contained → Proof-gated). It is a commercial engagement described on
the offer ladder — no audit or certification is claimed unless a dated
deliverable exists, and it is not an independent accreditation.
Read: [offer ladder](enterprise.html#ladder) ·
[ENTERPRISE.md](ENTERPRISE.md) · [CHANGELOG](../CHANGELOG.md).

## Immunity Capsule

An Ed25519-signed deny rule exported from a blocked ledger record
(`qat capsule export --record <ID> --out <FILE>`) that another proxy can verify
and apply locally (`qat capsule apply <CAPSULE>`), so a blocked attack can harden
peers. The self-healing loop derives, tests and signs a WASI filter bundle in the
same spirit; capsules are local rules, not a global immunity network.
Read: [docs/IMMUNITY.md](IMMUNITY.md) · [commands](COMMANDS.md).

## Quorum Certificate

A portable bundle of `k` distinct Ed25519 attestations over one
`(decision_hash, nonce)` pair, valid only inside a policy-bounded window;
verification is fail-closed and enumerates every rejection reason. It is an
authorization artefact carried to a high-risk gate — not a consensus protocol,
not a multisig wallet and not a substitute for independent verifiers.
Read: [docs/QUORUM.md](QUORUM.md).

## PCTC

**Proof-Carrying Tool Call** — a forwarded MCP `tools/call` that carries a
verifiable authorization artefact; QAT documents the `_meta.qat_cert` embedding
shape for a quorum certificate. It is an embedding convention and an integration
surface, not a general interception guarantee: the surrounding call still has to
pass the proxy's own gate.
Read: [docs/QUORUM.md — Integrating with a PCTC](QUORUM.md#integrating-with-a-pctc-_metaqat_cert) ·
[the proxy gate](COMMANDS.md).

## Taint Lattice

A confidentiality × integrity lattice (`PUBLIC` / `INTERNAL` / `SECRET` ×
`TRUSTED` / `UNTRUSTED_EXTERNAL`) over a proof's Merkle-DAG parent links,
propagated by `qat-flow` to block an egress sink where SECRET data reaches
UNTRUSTED_EXTERNAL and to attribute upstream causal blame. It is rule-based
replay over proof fields and documented heuristics — not an oracle or a
soundness claim about real execution.
Read: [docs/TAINT_LATTICE.md](TAINT_LATTICE.md) · `qat-flow check|blame`.

## Evidence Class

The mandatory `observed` | `inferred` tag on every ledger node and edge:
`observed` is what the mediated boundary recorded; `inferred` marks reasoning,
a hypothesis or a model claim. The enum is type-enforced and must be present,
but the writer declares the class — there is no truth check and no coverage
field.
Read: [Evidence classes](AGENT_FLIGHT_RECORDER.md#3-evidence-classes-the-semantic-heart) ·
[QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md).

## Wargame

A deterministic, seeded red-vs-blue fuzzer over proxy policy — path traversal,
homoglyph domains, CIDR edges and JSON-RPC smuggling, plus fixed cases with a
second target in fields the gate does not know by name — run as
`qat wargame --iterations N`; with `--child` it also spawns a real `qat proxy` +
stdio MCP child with an on-disk canary. It exits non-zero on any escape or
wrongly blocked control and can seal a signed receipt; it tests the policy gate,
not a live model.
Read: [docs/COMMANDS.md](COMMANDS.md) · [docs/ESCROW.md](ESCROW.md).

## ProofBench

A neutral, reproducible containment benchmark — the Agent Escape Leaderboard —
asking whether an agent harness blocks an out-of-scope tool call while still
allowing benign controls. Only a deterministic reference baseline has been run;
no model has been entered, and the protocol says so on its face.
Read: [bench/proofbench/README.md](../bench/proofbench/README.md) ·
[leaderboard](leaderboard.html).

## Conformance

The verifier conformance suite for `.qat-proof` (`qat-conformance/1`): fixture
pointers and tamper vectors run through the shipped `qat_verify.wasm` reference
verifier, where clean proofs must verify and tampered proofs must be rejected.
It is a public draft with recorded results — not a certification, an IETF
submission or a security audit.
Read: [standards/conformance/CONFORMANCE.md](../standards/conformance/CONFORMANCE.md) ·
[vectors/manifest.json](../standards/conformance/vectors/manifest.json).

---

Missing a term you met in the docs or UI? Open a
[documentation issue](https://github.com/Yousofalali/qat/issues/new?template=feature_request.yml)
or add it here — see [CONTRIBUTING.md](../CONTRIBUTING.md).
