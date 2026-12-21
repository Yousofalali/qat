# QAT for enterprises and sovereign programs

QAT's open-source core (Apache-2.0) is a local-first **Agent Flight Recorder**: a default-deny stdio MCP gate, a signed evidence ledger, and portable `.qat-proof` bundles that verify offline. The commercial work is integration, assurance, and field hardening around that core — not a gated fork of the CLI.

Engagements are delivered by **Yousof Al-Ali Al-Malkawi / STEADYWRK**, built in Jordan. → [Talk to Yousof](https://steadywrk.app/yousof)

## Engagement tracks

| Track | Who it is for | Scoped outcome | Commercial |
| --- | --- | --- | --- |
| **QAT Fleet Command** | Teams operating many agents and MCP servers across environments | A design-and-build engagement around your existing identity, storage, and SIEM/ticketing stack: agent inventory, `.qat-proof` intake and offline verification, policy rollout, evidence retention/export, and exception routing. | Scoped build/design partnership; **from $** |
| **Sovereign Compliance Attestation** | Teams that need AI and data-governance evidence for boards, customers, or regulators | An evidence-readiness assessment and attestation pack mapped to the framework you select: **SDAIA / Saudi PDPL**, **UAE PDPL**, **Jordan PDPL**, and/or **NIST AI RMF**. We map controls to QAT artifacts, run sample evidence through the CLI, and document gaps and owners. | Fixed-scope assessment; **from $** |
| **72h MCP Hardening Sprint** | Teams about to expose or adopt MCP tools | A time-boxed 72-hour sprint: threat model, a staging `qat proxy --auto-scope` pilot, `qat wargame` baseline, export and offline verification of a `.qat-proof`, an HTML dossier, and a prioritized hardening backlog with handover. | Fixed-scope sprint; **from $** |

Published list prices are not set. Each engagement is quoted after a short scoping conversation; **from $** is the entry marker, not a quotation. Nothing is billed until the scope and deliverables are agreed in writing.

## What you actually get

- A working evidence path: `qat proxy --auto-scope --proof-out session.qat-proof -- <command>` → `qat proof verify` → `qat dossier`.
- A written note of what the proof records, the limits of that record, and the gaps your team must own. The open CLI does not emit a framework control mapping.
- Integration work that fits your environment, not a dashboard demo. Fleet Command is built with you; share your existing stack and we will scope the smallest useful layer first.
- Finding-level handover: commands, artifacts, assumptions, unresolved risks, and owners.

## Honest scope

- **QAT is a flight recorder and policy gate, not a kernel sandbox.** `qat proxy` enforces decisions at the stdio MCP `tools/call` boundary. It is not syscall/egress interception, not general LLM moderation, and not a guarantee that an agent cannot cause harm through an allowed action or another channel.
- **The v2.4.0 CLI is not an enterprise control plane.** It does not ship SSO, RBAC, a multi-tenant fleet console, legal hold, or a full SIEM integration. Fleet Command is a scoped integration/build engagement around the open core; the exact boundary is agreed before work starts. The full command list is in [COMMANDS.md](COMMANDS.md).
- **Attestation is evidence-readiness work, not legal advice or certification.** QAT evidence can support a control narrative; it does not make an organization compliant by itself and does not imply endorsement by SDAIA, UAE or Jordanian authorities, or NIST. Applicability depends on jurisdiction, role, data, and facts only your counsel and auditors can assess. We do not sign off on compliance for you.
- **No security guarantee.** A wargame run covers the seeded vectors in that run; a clean result is not proof that no attack exists. Reports state exactly what was tested, on which build, and with which limits.
- **The open core stays open.** The CLI, proof verification, and local evidence workflow remain available under Apache-2.0 without a commercial agreement. Paid engagements fund integration, hardening, and evidence reporting.

## Good first conversation

Tell us: how many agents/MCP servers and where they run; which tool boundary you need to bound; the jurisdiction or framework you are answering to; your deployment constraints (local, cloud, or offline with no network); and the decision or deadline in front of you.

**Contact:** [https://steadywrk.app/yousof](https://steadywrk.app/yousof)

For the technical baseline, start with the [README](../README.md), [`qat proxy`](../README.md#the-90-second-proof-what-actually-runs), and [SECURITY.md](../SECURITY.md). For the evidence format, see [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) and [THREAT_MODEL.md](THREAT_MODEL.md).
