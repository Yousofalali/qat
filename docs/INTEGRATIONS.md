# QAT integrations — one line each

The point is to be the proof layer inside tools people already use, not another
destination. Below are working or planned recipes. **Status is explicit.**

## Claude Code / Claude plugin

**Working now (local checkout validated):**

```text
/plugin install qat --marketplace Yousofalali/qat
```

Or add the marketplace and install manually:

```text
/plugin marketplace add Yousofalali/qat
/plugin install qat@qat
```

The plugin bundles the QAT skill, the read-only MCP server and a one-step
`qat aegis demo` workflow. Validate with `claude plugin validate .`.

## Any agent that reads `SKILL.md`

Copy [`skills/qat/SKILL.md`](../skills/qat/SKILL.md) into the agent's skills
folder (Claude Code, Codex, Cursor, OpenCode, Copilot, DSH, etc.). The skill
teaches:

- trial-run before commit;
- how to read the effect list and policy reasons;
- offline verification;
- when to call `human.escalate_signed`;
- how to probe an MCP target safely.

## Claude Desktop / Cursor / VS Code / Copilot / Gemini CLI

For local **stdio** MCP servers:

```bash
qat wrap --list
qat wrap
# restart the agent; wrappers can be removed with:
qat wrap --undo
```

For remote **Streamable HTTP** MCP servers (preview in this branch):

```bash
qat proxy-http --auto-scope --workspace . --url https://example/mcp \
  --proof-out session.qat-proof
```

The agent still launches a stdio command; QAT POSTs allowed messages upstream
and blocks a denied `tools/call` before it leaves. OAuth and HTTP-only client
URLs are not covered yet; see [HTTP_PROXY.md](HTTP_PROXY.md).

## ECC / agent-harness operating systems

ECC's multi-harness skill/plugin ecosystem is a distribution layer, not a
competitor. Recommended:

1. install the QAT plugin/skill;
2. keep ECC's AgentShield for config/prompt scanning; use QAT for runtime
   effects and evidence;
3. for consequential commands, run `qat aegis run --workspace . -- <cmd>` as a
   dry run, inspect, then `--commit`;
4. attach `qat-oracle` for R2/R3 approvals.

Do not auto-merge QAT into ECC's hooks without their review; open a focused
integration PR or publish the skill first.

## Busbar / Bifrost gateways

**Design, not built:** pair the gateway's pre-action authority with QAT's
post-effect receipt.

1. Gateway enforces model routing, credentials, budgets and MCP/A2A allowlists
   before dispatch.
2. For consequential tool calls, the gateway (or a QAT sidecar) starts an
   Aegis effect transaction; the trial child runs the tool/command.
3. The gateway receives the signed receipt and can emit it alongside its
   preflight decision digest.
4. A future Busbar `kind: hook` or `busbar-webrequest-hook` sidecar can act as
   an evidence tap; it must never be a bypass of Busbar's own policy.

Do not claim integration until a real sidecar/hook and a test are in a repo.

## Pane / T3 Code / agent managers

Use their native approval/notify surfaces for UX, and QAT Oracle for the
cryptographically bound decision:

```bash
qat-oracle mcp --home ~/.qat/oracle
```

The agent calls `human.escalate_signed`; Pane/T3 or the Bench OS operator sees
the request; `qat-oracle respond` signs a decision; the agent calls
`human_get_decision` and includes the response with the Aegis receipt.

For worktree managers, each manager worktree is a natural trial boundary; a
QAT Aegis transaction can run inside it and prove the effect set before a merge.
Pane and T3 are not bundled and no code is copied.

## Agent-Reach / web-ingestion agents

Agent-Reach fetches untrusted web content into an agent's context. Treat every
result as adversarial input:

- route write/pay/message actions through QAT Aegis;
- use `qat proxy-http` for remote MCP servers once merged;
- apply a policy that allows reading/searching and escalates sends, payments
  and deletes;
- never claim the gate detects prompt injection in fetched text. It gates
  effects, not beliefs.

## reverse-api-engineer / generated API clients

RAE generates clients and MCP servers from browser traffic. Those artifacts are
untrusted code until reviewed.

1. run `qat-probe` (or `qat-probe demo` for the harness) on the generated MCP
   server before first use;
2. wrap it with `qat proxy --auto-scope -- <server command>` (stdio) or
   `qat proxy-http` (remote);
3. for generated scripts that write files, use `qat aegis run`;
4. inspect generated `.env.example` and never commit real tokens.

## Decepticon / T3MP3ST / offensive research

QAT does not compete on exploitation breadth. It can supply:

- a portable **proof-of-finding** for an authorized finding (minimized,
  redacted, signed);
- an effect transaction for a remediation command;
- a signed regression vector so a fix is re-tested and recorded.

No code reuse from AGPL red-team projects; interoperability only. Every target
needs explicit written authorization. QAT is not a CNA and does not auto-assign
CVE/CVSS.

## CI / release pipeline

`tools/evidence` turns claims and checks into signed verification receipts and a
deterministic changelog (see [RELEASE_EVIDENCE.md](RELEASE_EVIDENCE.md)).
Run it locally or in a workflow; pin the public key out of band before trusting
the demo key.

## Insurers, brokers and auditors

Three artifacts are the opening conversation, not a certification:

1. a verified Aegis receipt (F2) with pins;
2. an anchored/witnessed receipt (F3) when implemented;
3. a signed Oracle decision (F4) with a named role, scope and expiry.

Use [DESIGN_PARTNERS.md](launch/DESIGN_PARTNERS.md) for the pilot offer. Never
call a pilot “insured”.
