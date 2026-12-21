# QAT Shield for enterprises and sovereign programs

QAT Shield is the Apache-2.0 runtime kill-switch and SHA-256 receipt chain for AI agents and MCP servers. `qat proxy` decides each stdio `tools/call` before the child server sees it. Denied calls return JSON-RPC `-32001`. Every decision is a signed ledger node with a SHA-256 content digest. `qat proof verify` checks the `.qat-proof` offline.

The commercial work is integration, assurance, and field hardening around that open core. It is not a gated fork of the CLI.

Engagements are delivered by **Yousof Al-Ali Al-Malkawi / SteadyWrk**, Jordan. Product site: [https://qat.steadywrk.app](https://qat.steadywrk.app). Contact: [https://steadywrk.app/yousof](https://steadywrk.app/yousof).

## What a reviewer can run without talking to us

```bash
cargo build --release -p qat-cli --locked
./target/release/qat demo --catch-escape --home ./.qat-demo --proof-out ./session.qat-proof
./target/release/qat proof verify ./session.qat-proof
./target/release/qat controls --proof ./session.qat-proof --json --html controls.html
./target/release/qat dossier --proof ./session.qat-proof --out dossier.html
```

On 2026-12-21 UTC this tree’s release binary ran `qat demo --catch-escape` to completion: 6 `tools/call` decisions, 2 allowed, 4 blocked, proof verify `ok: true`. A one-character edit of record 1 made `qat proof verify` exit 1 and report that the SHA-256 digest no longer matched the canonical preimage. A live `qat proxy --auto-scope` session allowed `read_file` and blocked `write_file` and `run_shell`; the child MCP log contained only the allowed read.

Those runs are host-scoped demonstrations of the evidence path. They are not a certification, not a SOC 2 report, and not a penetration test.

## Engagement tracks

| Track | Who it is for | Scoped outcome | Commercial |
| --- | --- | --- | --- |
| **Fleet evidence path** | Teams operating many agents and MCP servers | Design-and-build around existing identity, storage, and SIEM/ticketing: agent inventory, `.qat-proof` intake, offline verification, policy rollout, evidence retention/export, exception routing. | Scoped partnership; quoted after scoping |
| **Evidence-readiness mapping** | Teams answering boards, customers, or regulators | Map a verified proof through `qat controls` onto the frameworks in the shipped mapping file; document gaps and owners. | Fixed-scope assessment; quoted after scoping |
| **MCP hardening sprint** | Teams about to expose or adopt MCP tools | Threat model, staging `qat proxy --auto-scope` pilot, `qat wargame` baseline, export and offline verification of a `.qat-proof`, HTML dossier, prioritized backlog. | Fixed-scope sprint; quoted after scoping |

Published list prices are not set. Nothing is billed until scope and deliverables are agreed in writing.

## Control mapping — what the CLI actually emits

`qat controls --proof FILE` verifies the proof, then maps it onto quoted provisions in [`standards/controls/mapping.json`](../standards/controls/mapping.json). The shipped mapping never returns `satisfies`. A tool-call proof can support part of a logging or integrity sentence. It cannot show secure storage, retention, completeness, model logs, user prompts, or that a legal duty applies.

Frameworks in mapping version `2026-12-20`:

| Framework | What a verified proxy proof did on 2026-12-21 | What it is not |
| --- | --- | --- |
| CBJ AI Framework | Traceability and tamper-evident log rows: `supports_in_part` | Not a CBJ finding |
| AIUC-1 | E015 / E015.4 rows: `supports_in_part`; E015.3 `does_not_address` | Not an AIUC-1 certification |
| EU AI Act | Art. 12 logging rows: `supports_in_part` | Not a conformity assessment; Chapter III dates are in [CONTROL_MAPPING.md](CONTROL_MAPPING.md) |
| NIST AI RMF 1.0 | MEASURE 2.4 and 2.8: `supports_in_part` | Not an RMF profile |
| OWASP Agentic 2026 | ASI02 and ASI10: `supports_in_part`; most others `does_not_address` | Awareness mapping only |
| SOC 2 TSC | CC6.1 and CC7.2: `supports_in_part`; CC7.3: `does_not_address` | Not a SOC 2 examination |

**Not in the shipped mapping file:** NCA AICG-1:2026, ISO/IEC 27001, ISO/IEC 42001, Jordan PDPL, Saudi PDPL, UAE PDPL. Counsel can still use a verified proof as an exhibit. The open CLI does not emit those control IDs. Do not describe QAT Shield as certified against any of them.

`qat controls` on the 2026-12-21 proxy proof: 29 rows, 16 `supports_in_part`, 13 `does_not_address`, 0 `satisfies`. Reproduce with the commands above. Details: [CONTROL_MAPPING.md](CONTROL_MAPPING.md).

## Honest scope

- **Policy gate, not a kernel sandbox.** Enforcement is the stdio MCP `tools/call` boundary. Unmediated tools, HTTP/SSE MCP, and syscalls are outside the gate.
- **The v2.4.0 CLI is not an enterprise control plane.** No SSO, RBAC, multi-tenant fleet console, legal hold, or full SIEM integration ships in the binary.
- **Attestation support is evidence-readiness work.** QAT evidence can support a control narrative. It does not make an organization compliant and does not imply endorsement by any regulator.
- **Tamper-evident, not tamper-proof.** Pin `--public-key`. Whoever holds `$QAT_HOME/keys` can re-sign history.
- **The open core stays open.** CLI, proof verification, and the local evidence workflow remain Apache-2.0 without a commercial agreement.

## Good first conversation

How many agents and MCP servers, and where they run. Which tool boundary must be bound. Which framework the evidence must speak to. Deployment constraints (local, cloud, or no network). The decision or deadline in front of you.

**Contact:** [https://steadywrk.app/yousof](https://steadywrk.app/yousof)  
**Product:** [https://qat.steadywrk.app](https://qat.steadywrk.app)  
**Source:** [https://github.com/Yousofalali/qat](https://github.com/Yousofalali/qat)

Technical baseline: [README](../README.md) · [`qat proxy`](COMMANDS.md) · [SECURITY.md](../SECURITY.md) · [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) · [THREAT_MODEL.md](THREAT_MODEL.md).
