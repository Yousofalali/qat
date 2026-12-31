# Why QAT

An AI agent now edits files, runs builds, calls tools, sends messages and moves money. When something goes wrong, one question matters, and today it has no portable answer:

> What did the action actually change, under whose authority, under which policy, with which human decision, and can I recompute that answer without trusting the person who ran it?

Three kinds of product stand near the question. None of them answers it.

| Product | What it gives | What stays open |
|---|---|---|
| A gateway before the action | Allow or deny, budgets, credentials | It cannot say what was changed afterwards |
| The agent's own session log | A readable history, approvals | It is the agent's account of itself |
| Observability after the action | Traces, alerts, dashboards | You have to trust the party that recorded them |

QAT makes the missing object: a record made at the moment of the action, from what really changed, signed, and checked by anyone, offline.

## What to use for which question

| You want to | Use | It does | It does not |
|---|---|---|---|
| Stand between an agent and its tools | `qat wrap`, `qat proxy`, `qat proxy-http` | Reads every `tools/call`, allows or refuses it, and signs the decision | See tools that are not routed through it |
| Prove what a command changed | `qat aegis run`, then `qat aegis verify` | Runs it in a copy, compares the files, applies a policy, commits or rolls back, seals the result | Observe network, messages or payments |
| Check somebody else's proof | `qat proof verify`, or the [browser verifier](https://yousofalali.github.io/qat/verify-receipt.html) | Recomputes hashes and signatures without a network | Prove that the recorder was honest |
| See it without installing | [Proof Theatre](https://yousofalali.github.io/qat/aegis.html) | Replays a transaction and lets you try to forge it | Replace the native verifier |
| Test an MCP server | [`qat-probe`](PROBE.md) | Reports a finding only when a planted canary moved | Replace a scanner, or prove that nothing is wrong |
| Bind a person's decision to one action | [`qat-oracle`](ORACLE.md) | Signs the request and the decision with separate keys, with an expiry | Say whether the person decided well |
| Look at several agents together | [`qat aegis compose`](COMPOSITION.md) | Adds up what was committed and applies one policy to the sum | Stop an action before it runs |

## What is hard here

1. **Effects.** File content is the easy case. Modes, renames, processes, sockets, messages and payments each need their own typed record, and a statement of what was not observed.
2. **Atomicity without a database.** A commit spans files and outside services. Aegis checks preconditions and rolls back on failure. It is not crash-atomic.
3. **Paths that move.** Between checking a path and writing to it, the path can change. Our own red team used that against the first build on Windows. It is closed there, and still open on Linux and macOS.
4. **Honest confinement.** “Sandboxed” means nothing without the backend, the boundary and the failure mode. Aegis reports what was enforced for each child, and it still trusts the host.
5. **Verifiers that agree.** Rust, WebAssembly, JavaScript and Python have to agree bit for bit on canonical JSON, integers and malformed input. A disagreement is a security bug.
6. **Several agents, one outcome.** Each does something allowed, and the sum is not.
7. **The person at the end.** A signature shows that a key signed. It does not show that somebody competent and free decided.
8. **Privacy.** Evidence can leak what it proves. Redaction has to survive verification.
9. **Time and witnesses.** A host that is taken over can rewrite its own local record. An outside timestamp or witness is not built yet.
10. **Claims about models.** A claim that a safeguard failed needs its own kind of evidence: the exact target, controls, raw outputs and a second party. The dispute of June 2026 shows what happens without it: [note 11](../research/11-contested-safety-claims.md), and a design in [AI_REDTEAM_EVIDENCE.md](AI_REDTEAM_EVIDENCE.md).

## Where it stands

QAT v3.0.0 is a research preview. It has not had an independent audit, and nobody outside the project has reproduced its measurements yet. What it claims is in [CLAIMS.md](CLAIMS.md) and [AEGIS_CLAIMS.md](AEGIS_CLAIMS.md), with the command behind each line. What comes next is in [ROADMAP.md](../ROADMAP.md).

The most useful thing you can do is break it: forge a receipt that verifies, or find a call that should have been refused. [SECURITY.md](../SECURITY.md) says where to send it.
