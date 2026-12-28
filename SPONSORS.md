# Sponsors & partners — fund the evidence layer for agents

QAT is an open-source **Agent Flight Recorder and proof-of-effect system** built in Aqaba, Jordan: signed default-deny scope, tamper-evident evidence, offline proofs, measured kernel evidence and a reproducible benchmark. The core stays **Apache-2.0** and usable by a student on a laptop.

Sponsorship pays for the unglamorous work that makes evidence trustworthy: **independent verification and audit, real hardware attestation, external transparency anchoring, package maintenance, Arabic education and security triage.**

> **Sponsorship never buys a claim.** No tier can change QAT Bench results, the claim register, the threat model, a roadmap verdict or a security disclosure. No sponsor endorsement is implied without written consent. Client and partner names are never published without permission.

**Current status (v3.0.0, 2026-12-28):** no sponsors or partners are active. This page describes what we are seeking and what funding would accomplish. It is not a claim of backing, revenue or commitments.

## What we are raising for — v3.1 unblockers

| Priority | What it funds | Why it matters now | Public evidence it would produce |
|---|---|---|---|
| **Independent verification & external audit** | A named external reviewer or university lab to reproduce QAT v3.0.0 and audit the receipt/verifier code | Everything today is first-party self-measurement; the gap register says so plainly | Published scope, findings, fixes, residual risks and a reproduction report |
| **Hardware-rooted attestation** | Access to TDX / SEV-SNP / TPM 2.0 / NVIDIA confidential-computing environments and engineering time | `qat-attest` appraises pinned-key EAT/CWT tokens only; it does not verify hardware quotes or vendor endorsement chains | Real quote-collection and appraisal logs, negative tests, hardware run receipt |
| **External timestamping & transparency** | Engineering plus service credits for RFC 3161, Sigstore Rekor/SCITT and independent witnesses | A compromised recorder can rewrite an unanchored local chain | Signed checkpoint publication, offline inclusion/witness verification, split-view test |
| **Public package maintenance** | npm, PyPI, crates.io, GitHub Packages release engineering and ongoing supply-chain hygiene | Evidence nobody can install cannot be evaluated | Published packages whose hashes match GitHub Releases, SLSA provenance and verifier parity |
| **Computer-use & workload-identity bridges** | Adapter engineering for observation-bound action evidence and WAG-aware authorization binding | Latest frontier work (Anthropic/OpenAI/OpenAI-NVIDIA signals) is moving here; QAT should interoperate | Tested adapters, conformance vectors and honest limits |
| **Arabic-first docs & Academy labs** | Technical writing, translation review, workshops for students in Jordan and MENA | Talent and adoption should not depend on English fluency | Arabic quickstart, labs, trained contributors |
| **Security maintenance** | Triage, bounty/recognition pool, CI minutes, long-term reproducible builds | Trust infrastructure needs maintenance beyond a launch | Public triage SLAs, resolved advisories and a healthy Hall of Proof |

## Tiers — a framework, not a fixed-price offer

| Tier | For | What it funds | What you get (fair, non-claim) |
|---|---|---|---|
| **Community Backer** | Individuals, student clubs, small teams | CI, test hardware, docs, translation | Name/logo here with consent; monthly engineering update; early access to release notes |
| **Compute-Hardware Partner** | AI / NPU / cloud / workstation vendors | Hardware for attestation, Linux/GPU/QEMU runs and benchmark hosts | Hardware named with specs in the recorded environment; a reproducible host card; collaboration on public measured results (never a guaranteed ranking) |
| **Evidence Infrastructure Sponsor** | Security vendors, insurers, auditors, cloud and agent platforms | Independent verification, external anchoring infrastructure, adapter engineering, maintenance | Scoped engineering agreement; roadmap input; co-design of evidence workflows; security findings handled per [SECURITY.md](SECURITY.md) |
| **Sovereign-Enterprise Founding Sponsor** | Banks, telecoms, critical services, MSSPs, government-adjacent labs | Air-gapped appliance work, fleet evidence exchange, private evaluation pilot, dedicated maintenance | Scoped pilot and support agreement; input into roadmap priorities; no exclusivity over the open format |

**In-kind:** confidential-computing or GPU credits · CI runners · a Linux host for Ring-0 runtime verification · independent review hours · translation review (Arabic/English) · design (SVG brand, film).

**How to talk to us:** [hello@steadywrk.app](mailto:hello@steadywrk.app) — subject `QAT sponsorship` · [steadywrk.app/contact](https://steadywrk.app/contact?subject=QAT%20sponsorship)

GitHub's **Sponsor** button uses the custom link in [`.github/FUNDING.yml`](.github/FUNDING.yml). GitHub Sponsors is not enabled on the account yet; the contact link is the current path.

## What sponsorship does not mean

- It does **not** imply endorsement, certification or "audited by" — even at the top tier.
- It does **not** give access to another customer's evidence, proof or keys.
- It does **not** buy priority in a security disclosure.
- It does **not** buy paid placement, citation influence, benchmark results or roadmap control — no vendor veto.
- It does **not** fund offensive capability, exploit defaults or bypass playbooks.

## Transparency

- All claims, failures and blocked tasks are published: [docs/BENCHMARKS.md](docs/BENCHMARKS.md), [docs/CLAIMS.md](docs/CLAIMS.md), [docs/AEGIS_CLAIMS.md](docs/AEGIS_CLAIMS.md), [ROADMAP.md](ROADMAP.md).
- Code: Apache-2.0 with the documented GPL-2.0-only eBPF exception — [LICENSE](LICENSE), [NOTICE](NOTICE).
- Sponsor list lives in this file. If listed by mistake, write to [hello@steadywrk.app](mailto:hello@steadywrk.app).
- Read why the evidence matters and what is still missing: [docs/FRONTIER_SIGNALS_2027.md](docs/FRONTIER_SIGNALS_2027.md) · [docs/COMPETITIVE_LANDSCAPE.md](docs/COMPETITIVE_LANDSCAPE.md).

**Founder & maintainer:** [Yousof Almalkawi](https://steadywrk.app/yousof) · STEADYWRK · Aqaba, Jordan.
