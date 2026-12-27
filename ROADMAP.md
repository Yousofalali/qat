# QAT roadmap

**Current release:** v2.7.0 · **Next:** v2.8 · **Then:** v3.0  
**Maintainer:** Yousof Al-Ali Al-Malkawi · **STEADYWRK** · [`https://qat.steadywrk.app`](https://qat.steadywrk.app)

This is the public plan. An item is **shipped** only when it is in the tree with a command, test, or other receipt. Everything else is **planned · not claimed**. No dates are promised.

Historical post-v1.0 notes stay in [docs/ROADMAP.md](docs/ROADMAP.md). Release facts stay in [CHANGELOG.md](CHANGELOG.md). Quantitative claims stay in [docs/CLAIMS.md](docs/CLAIMS.md).

## Where QAT is now (v2.7.0)

QAT is a local Agent Flight Recorder: signed default-deny scope, a tamper-evident ledger, deterministic replay, and an offline `.qat-proof`.

Shipped on the current line:

- Trust spine: `qat-ledger`, `qat-scope`, `qat-core`, `qat-cli`, offline `qat proof verify`
- T0 decision core: `qat brain decide`
- Stdio MCP firewall: `qat proxy`, `qat demo --catch-escape`, `qat wargame`
- Client rewrite: `qat wrap` for Claude Desktop, Claude Code, Cursor, VS Code, Copilot, Gemini CLI
- Read-only MCP server: `python mcp/qat_mcp_server.py`
- Framework adapters (source only): LangGraph, OpenAI Agents SDK, CrewAI
- Capability kernel companions: escrow, exec, flow, quorum, immunity, commitment-based disclosure (`qat-zk` is not zero-knowledge)
- Proof redaction, public-key pin, control mapping, conformance draft
- Aegis proof-of-effect transactions (research preview): `qat aegis run` / `demo` / `verify` / `compose`, browser Lens, `qat-probe`, `qat-oracle`, and the evidence engine

Known limits, still true:

- QAT is a seatbelt for mediated tools, not a sandbox for arbitrary code
- Linux CLI is built in CI; Linux Ring-0 / eBPF runtime is unverified
- No formal audit
- `npx @yousofalali/qat-proxy` and `uvx qat-proxy` are source packages, not published registries
- Cline and Windsurf configs are not rewritten by `qat wrap`

## v2.5 — contributor magnet

Make the first external PR obvious, small, and credited.

| Item | Status | What "done" requires |
|---|---|---|
| 10-minute first-PR guide, issue forms, PR receipt checklist | This change set | Docs and templates in tree; setup commands documented |
| 15 scoped starter issues | Ready to publish from [docs/GOOD_FIRST_ISSUES.md](docs/GOOD_FIRST_ISSUES.md) | Maintainer opens the GitHub issues |
| Hall of Proof for merged adversarial tests | Empty board in [docs/HALL_OF_PROOF.md](docs/HALL_OF_PROOF.md) | First merged bypass/regression test |
| `qat wrap` for Cline | Planned · not claimed | Config discovery, wrap, undo, tests, `docs/WRAP.md` |
| `qat wrap` for Windsurf | Planned · not claimed | Same bar as Cline |
| MCP tool for `qat controls` | Planned · not claimed | Read-only tool, schema, smoke transcript |
| OpenAI Agents SDK async guard | Planned · not claimed | Async tools fail closed; stdlib tests |
| CrewAI per-tool recording | Planned · not claimed | Tool start/end hashes, not only step/task callbacks |
| Independent Python / TypeScript / Go proof verifiers | Planned · not claimed | Accept clean proofs, reject tampered ones, no Rust verifier import |
| Compliance packs (PDPL rows, extra quoted frameworks) | Planned · not claimed | Quoted source, hash, `supports_in_part` ceiling, tests |
| New T0 review flags for current agent attack classes | Planned · not claimed | Flag + test + README; policy version bump if hashes change |

v2.5 does **not** claim a published npm/PyPI package, MCP conformance, or an independent audit.

## v3.0 — default path for agent evidence

Make QAT the recorder other runtimes can adopt without reading the whole tree.

| Item | Status | What "done" requires |
|---|---|---|
| HTTP / Streamable HTTP MCP gate | Planned · not claimed | Scope-gated proxy, tests, threat-model update. Tracked in spirit by open HTTP proxy work; not shipped in v2.7.0 |
| Published launchers (`qat-proxy` on npm and PyPI) | Planned · not claimed | Registry artefacts whose hashes match a GitHub release |
| Independent verifier interop | Planned · not claimed | At least one non-Rust verifier passing the public conformance vectors |
| Linux Ring-0 / BPF-LSM runtime receipt | Planned · not claimed | A real Linux host run; Windows advisory mode is not a substitute |
| External timestamp or witness | Planned · not claimed | Documented trust addition; embedded-key self-consistency stays labelled as such |
| Formal or independent review | Planned · not claimed | Named reviewer, protocol, raw findings, public corrections |
| `qat wrap` coverage for remaining common agent clients | Planned · not claimed | Each client listed with wrap/undo tests |

v3.0 still will not claim QAT is a sandbox, an LLM, a scanner, or an exploit kit.

## How work lands

1. Open the matching issue form.
2. Ship the smallest change with a test.
3. Maintainers review for evidence, default-deny, and licence.
4. Merged adversarial tests go to the Hall of Proof. Merged work of any kind can go to [CONTRIBUTORS.md](CONTRIBUTORS.md).

Security reports skip the public roadmap and go through [SECURITY.md](SECURITY.md).

## Out of scope

- Offensive defaults or tests against systems you do not own
- Superlative or comparative claims without a registered receipt
- Roadmap control sold with sponsorship — see [SPONSORS.md](SPONSORS.md)

## Help

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [docs/GOOD_FIRST_ISSUES.md](docs/GOOD_FIRST_ISSUES.md)
- [docs/QUICKSTART.md](docs/QUICKSTART.md)
- [GOVERNANCE.md](GOVERNANCE.md)
