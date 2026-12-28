# Adopt QAT — from one command to evidence in your stack

QAT is a research preview, not an audited production boundary. This page is for the people who still want to evaluate it seriously: developers wrapping MCP tools, platform teams building agent harnesses, researchers testing evidence formats, and sponsors funding the missing verification work.

## 1. Try it in five minutes

```bash
# Windows PowerShell
irm https://raw.githubusercontent.com/Yousofalali/qat/main/install.ps1 | iex

# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/Yousofalali/qat/main/install.sh | bash
```

Then:

```bash
qat doctor
qat aegis demo
qat wrap --list
```

- [Quick start](docs/QUICKSTART.md) · [Install](docs/INSTALL.md) · [Commands](docs/COMMANDS.md)
- No install: [browser Proof Theatre](https://yousofalali.github.io/qat/aegis.html) · [drop-any-receipt verifier](https://yousofalali.github.io/qat/verify-receipt.html) · [passport ZK verifier](https://yousofalali.github.io/qat/passport-zk.html)
- Read what is *not* proven first: [research preview boundaries](README.md#measured-results-and-what-is-not-proven) · [Aegis claim ledger](docs/AEGIS_CLAIMS.md)

## 2. Choose your adoption path

### A. I run AI agents with MCP tools

1. Run `qat wrap --list` to see which MCP client configs QAT recognises. It changes nothing.
2. Run `qat wrap` to put `qat proxy --auto-scope` in front of those servers, with a backup.
3. Run a normal session. Open a denied call and check the signed ledger / `.qat-proof`.
4. Report false positives and bypasses with a minimal fixture. That is the most valuable contribution you can make.

Boundary: QAT only sees calls routed through it. It is not a sandbox for arbitrary code and does not cover unproxied tools or shell built-ins.

### B. I build an agent framework, harness or sandbox

QAT is meant to be the **evidence plane**, not a replacement for your policy engine, sandbox or observability stack.

- Use Aegis-style proof-of-effect receipts for actions that change files; your harness owns authority and confinement.
- If your runtime is a computer-use harness (observation-bound actions, exact-call approvals, evidence-gated completion), QAT needs a typed adapter — see the v3.1 roadmap item and [Frontier signals 2027](docs/FRONTIER_SIGNALS_2027.md).
- Integrate through OpenTelemetry GenAI spans, in-toto statements, EAT/CWT or SCITT; those bridges are planned, not shipped, and we label them honestly.
- Open an issue titled `Integration: <framework>` with the action surface and what counts as an effect.

### C. I am a researcher, evaluator or cryptographer

- Reproduce the evidence: create the Python environment described in [repro/README.md](repro/README.md), then run `python repro/verify.py --all`. Report the exact commit and host.
- Attack the receipts: forge a receipt, alter a confinement field, replay an attestation challenge, reuse a Bulletproof transcript, or make Python and Rust disagree. Open an issue with bytes and commands.
- Submit a policy to [ProofBench](bench/proofbench/SUBMISSION.md) — only runs with a signed reproducible receipt earn a row.
- Read [docs/EAT_ATTESTATION.md](docs/EAT_ATTESTATION.md), [docs/PASSPORT_ZK.md](docs/PASSPORT_ZK.md), [docs/KERNEL_EVIDENCE.md](docs/KERNEL_EVIDENCE.md) and the [QAT ATI 2027 report](docs/papers/qat-ati-2027.html). If a claim is wrong, file the falsifier.

### D. I represent an insurer, auditor, bank or platform

- Start with [SPONSORS.md](SPONSORS.md) and [docs/FRONTIER_SIGNALS_2027.md](docs/FRONTIER_SIGNALS_2027.md).
- A serious pilot is scoped, time-boxed and evidence-first: one mediated workflow, one concrete dispute or audit question, one receipt format, one offline verification run by someone who does not trust the operator.
- We do not claim a customer, revenue, certification, insurance partnership or audit until it exists.

## 3. Two-week pilot shape

| Week | Goal | Artifact |
|---|---|---|
| 1 | Pick one workflow with real effects (file changes or MCP tool calls) and record the current boundary | Threat model note; baseline log; list of what QAT cannot see |
| 1 | Run `qat aegis demo`, then reproduce the Python kit on a clean host | Verifier output and discrepancies |
| 2 | Wrap one non-production server or tool; collect allowed/denied cases | Signed receipt bundle; false-positive list |
| 2 | Attempt one falsification: forge a receipt or bypass the gate with a benign control | Issue with exact bytes/commands; triage outcome |
| End | Decide go / no-go on a larger pilot | Public or private report agreed with both parties |

## 4. What adoption does not buy

- No "audited", "certified", "production-ready" or lab-endorsement language is for sale or implied.
- No sponsor can buy a ProofBench row, a claim, a benchmark result or a security disclosure decision.
- No fake stars, bots, paid engagement or astroturfing. Growth comes from useful evidence and integrations.
- No customer logo is listed without written permission.

## 5. Current distribution status (2026-12-28)

- **GitHub Releases:** v3.0.0 release assets and checksums are the canonical download.
- **GitHub Packages:** the tag workflow is configured to publish the thin npm launcher to GitHub Packages (`@yousofalali/qat-proxy`); public npmjs/PyPI/crates.io publication still requires registry credentials and is tracked in [ROADMAP.md](ROADMAP.md).
- **MCP Registry:** metadata publication is automated by OIDC at release; it is a local stdio server listing, not a hosted endpoint.
- **Website/docs:** <https://yousofalali.github.io/qat/> and <https://qat.steadywrk.app/>.

If a link or claim is wrong, open an issue. Evidence first.
