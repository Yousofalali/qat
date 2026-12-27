---
name: qat
description: Bound an agent's actions, observe the real effects, rule on them, commit or roll back, and prove what happened with an offline-verifiable receipt. Use when an agent writes files, runs commands, calls MCP tools, needs a human decision, or must verify what another agent did.
---

# QAT — proof-of-effect for agents

QAT is the local flight recorder and effect gate. It turns an action into a signed, replayable transaction:
**snapshot → confined trial → real-effect diff → policy verdict → commit/rollback → proof**.
No account. No cloud. No model in the decision path.

## Install

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/Yousofalali/qat/main/install.ps1 | iex
```

Linux / macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash
```

New terminal, then run the zero-setup proof:

```bash
qat aegis demo
```

The demo runs one transaction that commits two effects and one that is blocked and rolled back, then verifies both proofs. Open the generated `.aegis.json` in `docs/aegis.html` (served by any local HTTP server) for offline browser verification and time-travel playback.

## Gate a real command

Start with a dry run. The command runs in a trial copy; the real workspace is untouched.

```bash
qat aegis run --workspace . -- <command> [args...]
```

Read the observed effects. If the outcome is `ALLOW` and the effects are what you intended:

```bash
qat aegis run --workspace . --commit -- <command> [args...]
```

What the defaults mean:

- `--confine required` is the default: the trial child only runs if the OS sandbox is applied (Windows AppContainer + Job Object; Linux Landlock + seccomp). Commit refuses an unconfined trial.
- Allowed writes by default: `src/**`, `docs/**`, `tests/**`, `README.md`. Everything else is blocked. No deletes. Max 64 files / 2 MiB per transaction.
- The command's exit code matters: a non-zero exit or timeout blocks commit by default.
- `--preview` is opt-in and includes bounded before/after text in the signed receipt. Without it, only hashes and metadata are recorded.
- The receipt, policy, effects, state roots and commit record are signed into the QAT ledger; the command's raw arguments are recorded only as a digest.

To change the envelope, pass `--policy my-policy.json` (see `docs/AEGIS.md`). Do not widen the policy just to make a call pass; if the effect is not acceptable, change the command or ask a human.

## Verify a proof

```bash
qat aegis verify proof.aegis.json --public-key <64-hex-ledger-key>
qat proof verify proof.qat-proof --public-key <64-hex-ledger-key>
```

`qat aegis verify` recomputes the receipt id, policy hash, tree roots, diff, effect root, policy verdict, ledger-node bindings and commit consistency. Without `--public-key` it reports `self-consistent` — the proof is internally consistent, but the signer's identity is not pinned.

## Ask a human — signed

When an action is high-risk, irreversible, or the policy returns `BLOCK` and you need an exception, use the QAT Oracle MCP server instead of guessing:

```bash
qat-oracle mcp --home ~/.qat/oracle
```

Tools:

- `human.escalate_signed` — create a request bound to the action digest, risk level, queue and expiry; returns a signed request id.
- `human_get_decision` — return the signed human response, status or expiry.
- `human_verify_decision` — verify the request/response signatures and binding offline.

A signed human decision is consent, not proof of competence. Never edit a request after it is signed; a changed action digest invalidates it.

## Test an MCP target — authorized only

```bash
qat-probe demo
qat-probe run --target "<local MCP server command>" --out findings/ --home .qat-probe
```

`qat-probe` is a proof-of-finding harness: it runs a deterministic probe corpus against a local stdio MCP target, confirms findings with a canary-effect oracle, and writes a minimized, redacted finding plus a signed `.qat-proof`. Use it only on systems you own or are explicitly authorized to test. It is not a CNA, not a complete scanner, and does not prove absence of vulnerabilities.

## Rules

- Quote exact verdicts, receipt ids, roots and exit codes. Never invent a passing result.
- Do not weaken scope, edit a proof, or claim `enforced` when the receipt says otherwise.
- A proof binds what the recorder observed and signed. It is not remote attestation of a compromised host, not a compliance certificate, and not a guarantee about effects outside the observed surface.
- Prefer `qat aegis run` over direct shell writes for consequential work; commit only after reading the effect list.
- Report blocks and the reason code (`write_not_allowed`, `denied_path`, `delete_not_allowed`, `command_exited_nonzero`, `execution_timed_out`, etc.).

[Proof-of-effect docs](../../docs/AEGIS.md) · [Agent Flight Recorder](../../README.md) · [Human oracle](../../docs/ORACLE.md) · [Probe](../../docs/PROBE.md) · [Spec](../../docs/specs/draft-almalkawi-qat-aegis-effect-receipts-00.md)
