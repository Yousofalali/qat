# 11 — Contested safety claims: the June 2026 Fable 5 episode

**Research note** · written 27 December 2026, shortened 30 December 2026. Links were read on 26 and 27 December 2026.

This note reads one public dispute for its evidence. It does not decide who was right, it reproduces no attack technique, and it is not a statement about the safety of any model.

## What happened

| Date (2026) | Event | Source |
|---|---|---|
| 9 June | Anthropic releases Claude Fable 5 with a separate classifier layer that routes high-risk requests to an earlier model | SecurityWeek; CSA |
| Within days | A well-known jailbreaker says on X that they got past the model's safeguards, and posts screenshots and a text said to be its internal system prompt | SecurityWeek; CSA |
| 12 June | Anthropic answers that the post does not show a jailbreak of its safety systems: getting a model to continue after a refusal is a known limitation, the classifiers are separate, some of the outputs did not come from Fable 5, and the rest was public information | SecurityWeek |
| 12 June | The U.S. Department of Commerce restricts foreign access to the model; Anthropic disables it worldwide | Reuters; CRS |
| 30 June | The restriction is lifted. The model returns on 1 July with a changed classifier, and a rubric for the severity of jailbreaks is announced | CRS; CSA |

## What was missing

Nobody outside could check either side. The public record had screenshots, a press statement and an internal review. It did not have the target and its exact version, the protocol, the control runs, a comparison with what earlier models already answer, digests of the raw outputs, who judged them, or a second party who repeated it. In that gap, a government acted.

So a claim that a model's safeguards failed, and a claim that they held, both need the same thing as a claim that an agent changed a file: an evidence object that a third party can open. QAT's design for that object is in [AI_REDTEAM_EVIDENCE.md](../docs/AI_REDTEAM_EVIDENCE.md). It is a design, not a shipped feature.

## What is not established

- The details of the technique, and whether the posted system prompt is real.
- Whether each screenshot shows what it was said to show.
- Whether the outputs gave anyone a meaningful advantage.
- How well the changed classifier works.

Two papers do show that prompt-level bypasses are measurable across current models: [AutoRedTeamer](https://arxiv.org/abs/2503.15754) (2025) and [Bijection Learning](https://arxiv.org/abs/2410.01294) (2024). They measure success under their own judges and settings, and they do not define what counts as a safety breach. This is one reason QAT does not treat a model's refusal as a control.

## Sources

- [SecurityWeek, “Anthropic Disputes Fable 5 AI Jailbreak”](https://www.securityweek.com/anthropic-disputes-fable-5-ai-jailbreak/), 12 June 2026.
- [Reuters](https://www.reuters.com/5f374b32b07b/technology/us-blocks-foreign-access-anthropics-most-advanced-ai-models-axios-reports-2026-06-13/), 12 and 13 June 2026.
- [Congressional Research Service, IF13217](https://www.congress.gov/crs_external_products/IF/HTML/IF13217.html), updated 14 October 2026.
- [Cloud Security Alliance, “Rating AI Jailbreaks: The Fable 5 Episode”](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-jailbreak-severity-framework-governance/), 2 July 2026. Secondary analysis.
