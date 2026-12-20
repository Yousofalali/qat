---
name: qat
description: Use QAT when an agent calls MCP tools and you need to bound and prove what it did. Covers qat proxy --auto-scope, qat proof verify, qat dossier, and qat wargame.
---

# QAT — Agent Flight Recorder

QAT is a local-first flight recorder for agents: a default-deny stdio MCP gate, a signed evidence ledger, and portable `.qat-proof` bundles that verify offline. Drop this file into your agent's skills directory as `qat/SKILL.md` (Claude Code, Cursor, or OpenClaw).

**Use this skill when:**

- You run or wrap a stdio MCP server and want default-deny tool-call policy plus a session proof: `qat proxy --auto-scope -- <cmd>`.
- Someone hands you a `.qat-proof` and you must check it offline: `qat proof verify`.
- You need a readable incident/compliance handoff from a proof: `qat dossier`.
- You want a seeded red-vs-blue check of the proxy policy: `qat wargame`.
- You do **not** need syscall/kernel sandboxing, generic LLM moderation, or compliance certification.

**Get the CLI:** install from [GitHub Releases](https://github.com/Yousofalali/qat/releases) or the [repo quickstart](https://github.com/Yousofalali/qat#readme). In CI, `Yousofalali/qat@v1.2.0` (root `action.yml`) downloads the official Linux release asset, checks SHA256SUMS, verifies a proof, and can render a dossier.

## 1. Bound a stdio MCP server

```bash
qat proxy --auto-scope --workspace . --proof-out session.qat-proof -- python ./my_mcp_server.py
```

- Put QAT between the MCP client and the child server. Stdout stays JSON-RPC; diagnostics and the proof summary go to stderr; exit code follows the child.
- `--auto-scope` grants read/list/recon only, workspace-bound file paths, and localhost/loopback network targets. Deny and review are answered with JSON-RPC `-32001` and never reach the child.
- Without `--auto-scope` or `--scope-grant FILE`, tool calls are default-denied while `initialize` and `tools/list` still pass.
- This is a stdio policy gate, not syscall interception.

## 2. Verify and package evidence

```bash
qat proof verify session.qat-proof
qat dossier --proof session.qat-proof --out incident.html
qat wargame --iterations 128 --proof-out wargame.qat-proof
```

- `proof verify` checks Ed25519 signatures and the BLAKE3 chain offline, prints `{"ok": true, "records": ..., "head": ..., "ledger_public_key": ...}`, and exits non-zero on tamper. It trusts the embedded ledger key unless you compare that key out of band.
- `dossier` renders only after the proof verifies. The result is one self-contained HTML file: inline CSS, no scripts or external assets.
- `wargame` runs deterministic seeded attack and control vectors, exits non-zero on an escape or wrongly blocked control, and writes a signed receipt. Add `--json` for a machine-readable summary.
- `qat brain decide --input request.json` evaluates one offline allow/deny/review request (T0 only).

## Operating rules

- Quote exact output and exit codes: verdict, record count, head hash. Never invent a passing result.
- Do not weaken scope to make a call pass. Report deny/review with its reasons.
- A JSONL adapter log or a wargame run is not proof of security; signed evidence is a `.qat-proof`.
- QAT is local-first and offline-verifiable. It does not by itself make an organization compliant, nor enforce kernel-level policy.

[Repo](https://github.com/Yousofalali/qat) · [Live playground](https://yousofalali.github.io/qat/) · [Author — /yousof](https://steadywrk.app/yousof)
