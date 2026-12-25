---
name: qat
description: Use QAT when an agent calls MCP tools and you need to bound and prove what it did. Covers qat proxy --auto-scope, qat wrap, qat proof verify/redact, qat dossier, qat wargame and qat escrow.
---

# QAT — Agent Flight Recorder

QAT is a local-first flight recorder for agents: a default-deny stdio MCP gate, a signed evidence ledger, and portable `.qat-proof` bundles that verify offline. Drop this file into your agent's skills directory as `qat/SKILL.md` (Claude Code, Cursor, or OpenClaw).

**Use this skill when:**

- You want the MCP servers of Claude, Cursor, VS Code, Copilot or Gemini CLI to read and list only, with a record: `qat wrap`.
- You run or wrap a stdio MCP server and want default-deny tool-call policy plus a session proof: `qat proxy --auto-scope -- <cmd>`.
- Someone hands you a `.qat-proof` and you must check it offline: `qat proof verify`.
- You need a readable incident/compliance handoff from a proof: `qat dossier`.
- You want a seeded red-vs-blue check of the proxy policy: `qat wargame`.
- You do **not** need syscall/kernel sandboxing, generic LLM moderation, or compliance certification.

**Get the CLI:** install from [GitHub Releases](https://github.com/Yousofalali/qat/releases) (current: v2.5.0) or the [repo quickstart](https://github.com/Yousofalali/qat#readme). In CI, `Yousofalali/qat@v2.5.0` (root `action.yml`) downloads the official Linux release asset, checks SHA256SUMS, verifies a proof, and can render a dossier. Full command list: [docs/COMMANDS.md](docs/COMMANDS.md).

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

## Operating rules

- Quote exact output and exit codes: verdict, record count, head hash. Never invent a passing result.
- Do not weaken scope to make a call pass. Report deny/review with its reasons.
- A JSONL adapter log or a wargame run is not proof of security; signed evidence is a `.qat-proof`.
- QAT is local-first and offline-verifiable. It does not by itself make an organization compliant, nor enforce kernel-level policy.

[Repo](https://github.com/Yousofalali/qat) · [Live playground](https://yousofalali.github.io/qat/) · [Author — /yousof](https://steadywrk.app/yousof)
