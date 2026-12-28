# QAT for enterprises and sovereign programs

QAT's open-source core (Apache-2.0) is a local-first **Agent Flight Recorder**: a default-deny stdio MCP gate, a signed evidence ledger, and portable `.qat-proof` bundles that verify offline. The commercial work is integration, assurance, and field hardening around that core — not a gated fork of the CLI.

Engagements are delivered by **Yousof Almalkawi / STEADYWORK**, built in Aqaba, Jordan. → [Talk to Yousof](https://steadywrk.app/yousof)

## Commercial offer ladder

The canonical, current offer names, deliverables and public price bands are maintained on the live enterprise page: [Enterprise AI Agent Assurance](https://steadywrk.app/enterprise-ai-assurance). The open CLI stays free; paid work funds integration, hardening and evidence reporting.

| Offer | Who it is for | Scoped outcome | Commercial |
| --- | --- | --- | --- |
| **Executive AI Agent Risk Briefing** | Executives who own AI risk | Private briefing and a written readout with priority evidence gaps and a follow-through path | Quoted on the public enterprise page |
| **Paid evidence pilot** | Teams evaluating one agent workflow | A fixed-length pilot around one boundary, ending in a signed proof, dossier and go/no-go memo | Quoted on the public enterprise page |
| **MCP Hardening Sprint** | Teams about to expose or adopt MCP tools | A time-boxed sprint: threat model, a staging `qat proxy --auto-scope` pilot, `qat wargame` baseline, export and offline verification of a `.qat-proof`, an HTML dossier, and a prioritized hardening backlog with handover. | Fixed-scope sprint; quoted on the public enterprise page |
| **Adversarial Red-Team & Evidence Audit** | Teams whose agents touch money, data or code | Agreed-scope adversarial review and a finding-level dossier naming what held, what did not, owners and next steps | Quoted on the public enterprise page |
| **QAT Verified — evidence audit and badge licence** | Agent vendors, MCP servers and agentic SaaS | Evidence audit and conformance pack for one named build; badge licence under a written agreement | Quoted on the public enterprise page |
| **Sovereign Agent Evidence Room** | Banks, telcos, ministries and regulated groups | An air-gap-capable evidence room around the open core, with English dossiers, retention/export design and offline verification workflow | Quoted on the public enterprise page |

Public commercial terms (fixed fees, bands, deposits, badge licence and cohort timing) live on the enterprise page. They are commercial terms, not technical claims, and are not duplicated here to avoid stale numbers. Where [docs/enterprise.html](enterprise.html) describes a different packaging ladder, treat the live enterprise page as the commercial source of truth and reconcile the brief before reuse.

## What you actually get

- A working evidence path: `qat proxy --auto-scope --proof-out session.qat-proof -- <command>` → `qat proof verify` → `qat dossier`.
- A written note of what the proof records, the limits of that record, and the gaps your team must own. The open CLI includes `qat controls`, which maps a verified proof to quoted framework provisions as partial or not-addressed rows; that report is not a compliance finding or certification.
- Integration work that fits your environment, not a dashboard demo. Fleet Command is built with you; share your existing stack and we will scope the smallest useful layer first.
- Finding-level handover: commands, artifacts, assumptions, unresolved risks, and owners.

## Honest scope

- **QAT is a flight recorder and policy gate, not a kernel sandbox.** `qat proxy` enforces decisions at the stdio MCP `tools/call` boundary. It is not syscall/egress interception, not general LLM moderation, and not a guarantee that an agent cannot cause harm through an allowed action or another channel.
- **The v2.7.0 CLI is not an enterprise control plane.** It does not ship SSO, RBAC, a multi-tenant fleet console, legal hold, or a full SIEM integration. Fleet Command is a scoped integration/build engagement around the open core; the exact boundary is agreed before work starts. The full command list is in [COMMANDS.md](COMMANDS.md).
- **Attestation is evidence-readiness work, not legal advice or certification.** QAT evidence can support a control narrative; it does not make an organization compliant by itself and does not imply endorsement by SDAIA, UAE or Jordanian authorities, or NIST. Applicability depends on jurisdiction, role, data, and facts only your counsel and auditors can assess. We do not sign off on compliance for you.
- **No security guarantee.** A wargame run covers the seeded vectors in that run; a clean result is not proof that no attack exists. Reports state exactly what was tested, on which build, and with which limits.
- **The open core stays open.** The CLI, proof verification, and local evidence workflow remain available under Apache-2.0 without a commercial agreement. Paid engagements fund integration, hardening, and evidence reporting.

## Good first conversation

Tell us: how many agents/MCP servers and where they run; which tool boundary you need to bound; the jurisdiction or framework you are answering to; your deployment constraints (local, cloud, or offline with no network); and the decision or deadline in front of you.

**Contact:** [https://steadywrk.app/yousof](https://steadywrk.app/yousof)

For the technical baseline, start with the [README](../README.md), [`qat proxy`](../README.md#the-90-second-proof-what-actually-runs), and [SECURITY.md](../SECURITY.md). For the evidence format, see [QAT_PROOF_SPEC.md](QAT_PROOF_SPEC.md) and [THREAT_MODEL.md](THREAT_MODEL.md).
