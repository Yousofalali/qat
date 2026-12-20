# Sponsors & partners — fund the flight recorder

QAT is an open-source **Agent Flight Recorder** built in Aqaba, Jordan: signed scope, tamper-evident evidence, offline proofs and a pre-registered benchmark. The core stays **Apache-2.0** and usable by a student on a laptop. Sponsorship pays for the unglamorous parts that make evidence trustworthy: independent evaluations, hardware, documentation, Arabic education and maintenance.

> **Sponsorship never buys a claim.** No tier can change QAT Bench results, the claim register, the threat model or a security disclosure. No sponsor endorsement is implied without written consent. Client and partner names are never published without permission.

## Tiers (framework — a proposal, not an offer with a fixed price)

**No sponsors or partners are active at v1.0.0.** This is the framework for future support, not a claim of current backing.

| Tier | For | What it funds | What you get (fair, non-claim) |
|---|---|---|---|
| **Community Backer** | Individuals, student clubs, small teams | CI minutes, test hardware, docs | Name/logo in this file with consent; monthly engineering update; early access to releases |
| **Compute-Hardware Partner** | AI / NPU / cloud / workstation vendors | Benchmark hardware (Intel Core Ultra NPU, Arc iGPU, NVIDIA, ARM), cloud runners for Linux/Ring-0 verification, CI | Hardware named in the bench environment with specs; a reproducible QAT Bench host card; collaboration on public, measured results (never a guaranteed ranking) |
| **Sovereign-Enterprise Founding Sponsor** | Banks, telecoms, critical services, MSSPs, government-adjacent labs | Air-gapped appliance work, fleet federation (QUIC mesh), evidence-export integrations, private evaluation pilot, dedicated maintenance | Scoped pilot and support agreement; input into roadmap priorities; co-design of evidence workflows. Security findings handled per `SECURITY.md`. |

**In-kind:** compute credits · NPU/iGPU workstations · CI runners · a Linux host for Ring-0 verification · translation review (Arabic/English) · design (SVG brand, film).

**How to talk to us:** [hello@steadywrk.app](mailto:hello@steadywrk.app) — subject `QAT sponsorship` · [steadywrk.app/contact](https://steadywrk.app/contact?subject=QAT%20sponsorship)

## What sponsorship does not mean

- It does **not** imply endorsement, certification or "audited by" — even at the top tier.
- It does **not** give access to another customer's evidence, proof or keys.
- It does **not** buy priority in a security disclosure.
- It does **not** buy **paid placement, citation influence, or roadmap control** — no vendor control, no veto.
- No sponsorship of offensive capability: QAT's launch surface is the **trust spine** (scope, ledger, replay, proof). Offensive/exploit defaults are not part of the public core.

## What your money buys (measurable)

1. **Independent verification** — pay a third party (university lab, evaluator) to re-run QAT Bench and publish raw logs.
2. **Linux / Ring-0 verification** — a real Linux host so the eBPF backend leaves `UNVERIFIED`.
3. **Bench tasks 05–12** — 7 `not_run` + QB-07 `BLOCKED` (no WSL2) (binary x-ray, crash→patch, RSI hot-load, HUD, air-gap …).
4. **Arabic-first docs & Academy labs** — `ACADEMY.md`, for students in Jordan and the MENA region.
5. **Maintenance & security** — triage, releases, reproducible builds, SBOM/SLSA.

## Transparency

- All QAT Bench results, failures and BLOCKED tasks are published: [docs/BENCHMARKS.md](docs/BENCHMARKS.md), [docs/CLAIMS.md](docs/CLAIMS.md).
- The code is Apache-2.0 (with the documented GPL-2.0-only eBPF exception): [LICENSE](LICENSE), [NOTICE](NOTICE).
- Sponsor list lives in this file. If you are listed by mistake, write to [hello@steadywrk.app](mailto:hello@steadywrk.app).

**Founder & maintainer:** [Yousof Almalkawi](https://steadywrk.app/yousof) · STEADYWORK · Aqaba, Jordan.
