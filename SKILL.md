---
name: qat
description: Bound an agent's actions, observe the real effects, rule on them, commit or roll back, and prove what happened with offline-verifiable receipts. Covers qat proxy --auto-scope, qat wrap, qat proof verify/redact, qat dossier, qat wargame, qat escrow and qat aegis.
---

# QAT — Agent Flight Recorder and proof of effect

QAT is a local-first flight recorder and effect gate for agents. It turns an action into a signed, replayable transaction:
**snapshot → confined trial → real-effect diff → policy verdict → commit/rollback → proof**.
No account. No cloud. No model in the decision path.

**Use this skill when:**

- You want the MCP servers of Claude, Cursor, VS Code, Copilot or Gemini CLI to read and list only, with a record: `qat wrap`.
- You run or wrap a stdio MCP server and want default-deny tool-call policy plus a session proof: `qat proxy --auto-scope -- <cmd>`.
- An agent is about to write files or run a consequential command and you want a trial first: `qat aegis run`.
- Someone hands you a `.qat-proof` or `.aegis.json` and you must check it offline: `qat proof verify`, `qat aegis verify`.
- You need a readable incident/compliance handoff from a proof: `qat dossier`.
- You want a seeded red-vs-blue check of the proxy policy: `qat wargame`.
- You do **not** need syscall/kernel sandboxing for arbitrary workloads, generic LLM moderation, or compliance certification.

**Get the CLI:** install from [GitHub Releases](https://github.com/Yousofalali/qat/releases) (current: v2.5.1) or the [repo quickstart](https://github.com/Yousofalali/qat#readme). In CI, `Yousofalali/qat@v2.5.1` (root `action.yml`) downloads the official Linux release asset, checks SHA256SUMS, verifies a proof, and can render a dossier. Full command list: [docs/COMMANDS.md](docs/COMMANDS.md).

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

## 1. Bound a stdio MCP server

```bash
qat proxy --auto-scope --workspace . --proof-out session.qat-proof -- python ./my_mcp_server.py
```

- Put QAT between the MCP client and the child server. Stdout stays JSON-RPC; diagnostics and the proof summary go to stderr; exit code follows the child.
- `--auto-scope` grants read/list/recon only, workspace-bound file paths, and localhost/loopback network targets. Files that usually hold passwords or keys are refused. Deny and review are answered with JSON-RPC `-32001` and never reach the child.
- A call may name one target. A path, an address or a command in any other field, also nested or in a list, denies the call, and the reason names the field. Ordinary text passes; a single plain word in a field with an unknown name counts as text.
- Without `--auto-scope` or `--scope-grant FILE`, tool calls are default-denied while `initialize` and `tools/list` still pass.
- This is a stdio policy gate, not syscall interception.

## 2. Verify and package evidence

```bash
qat proof verify session.qat-proof
qat dossier --proof session.qat-proof --out incident.html
qat wargame --iterations 128 --proof-out wargame.qat-proof
```

- `proof verify` checks Ed25519 signatures and the BLAKE3 chain offline, prints `{"ok": true, "records": ..., "head": ..., "ledger_public_key": ...}`, and exits non-zero on tamper. It trusts the embedded ledger key unless you compare that key out of band; `trust` in the output says which of the two was checked.
- `proof verify <proof> --public-key <64-hex>` pins the ledger key (v2.0.0+); without a pin the check is self-consistent-only. `qat proof redact --proof IN --out OUT` writes a separate `qat.redacted-proof/1` projection (not signed, not encryption); verify it with `qat proof verify-redacted OUT --original IN`.
- `dossier` renders only after the proof verifies. The result is one self-contained HTML file: inline CSS, no scripts or external assets.
- `wargame` runs deterministic seeded attack and control vectors plus fixed cases with a second target in other fields, exits non-zero on an escape or wrongly blocked control, and writes a signed receipt. Add `--json` for a machine-readable summary; `--child` also spawns a real `qat proxy` + stdio MCP child with an on-disk canary (v2.1.0).
- `qat brain decide --input request.json` evaluates one offline allow/deny/review request (T0 only).
- `qat escrow lock|check|status|revoke` gates a payload release on an offline-verified, pinned proof (v2.0.0); it is a local cryptographic gate, not a bank. `qat doctor` reports TPM presence only, not hardware attestation.

## 3. Gate a real command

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

## 4. Verify an Aegis proof

```bash
qat aegis verify proof.aegis.json --public-key <64-hex-ledger-key>
```

`qat aegis verify` recomputes the receipt id, policy hash, tree roots, diff, effect root, policy verdict, ledger-node bindings and commit consistency. Without `--public-key` it reports `self-consistent` — the proof is internally consistent, but the signer's identity is not pinned.

## 5. Ask a human — signed

When an action is high-risk, irreversible, or the policy returns `BLOCK` and you need an exception, use the QAT Oracle MCP server instead of guessing:

```bash
qat-oracle mcp --home ~/.qat/oracle
```

Tools:

- `human.escalate_signed` — create a request bound to the action digest, risk level, queue and expiry; returns a signed request id.
- `human_get_decision` — return the signed human response, status or expiry.
- `human_verify_decision` — verify the request/response signatures and binding offline.

A signed human decision is consent, not proof of competence. Never edit a request after it is signed; a changed action digest invalidates it.

## 6. Test an MCP target — authorized only

```bash
qat-probe demo
qat-probe run --target "<local MCP server command>" --out findings/ --home .qat-probe
```

`qat-probe` is a proof-of-finding harness: it runs a deterministic probe corpus against a local stdio MCP target, confirms findings with a canary-effect oracle, and writes a minimized, redacted finding plus a signed `.qat-proof`. Use it only on systems you own or are explicitly authorized to test. It is not a CNA, not a complete scanner, and does not prove absence of vulnerabilities.

## Operating rules

- Quote exact output and exit codes: verdict, record count, head hash, receipt id, roots. Never invent a passing result.
- Do not weaken scope or policy to make a call pass. Report deny/review with its reasons.
- A JSONL adapter log or a wargame run is not proof of security; signed evidence is a `.qat-proof`.
- A proof binds what the recorder observed and signed. It is not remote attestation of a compromised host, not a compliance certificate, and not a guarantee about effects outside the observed surface.
- QAT is local-first and offline-verifiable. It does not by itself make an organization compliant, nor enforce kernel-level policy.

[Proof-of-effect docs](docs/AEGIS.md) · [Agent Flight Recorder](README.md) · [Human oracle](docs/ORACLE.md) · [Probe](docs/PROBE.md) · [Spec](docs/specs/draft-almalkawi-qat-aegis-effect-receipts-00.md) · [Repo](https://github.com/Yousofalali/qat) · [Live playground](https://yousofalali.github.io/qat/) · [Author — /yousof](https://steadywrk.app/yousof)
