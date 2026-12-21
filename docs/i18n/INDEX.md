# QAT Shield — language index

**QAT Shield** is the public name of **QAT** (قَطّ): an AI-agent runtime kill-switch and a verifiable SHA-256 receipt chain. Canonical site: [https://qat.steadywrk.app](https://qat.steadywrk.app). Source: [Yousofalali/qat](https://github.com/Yousofalali/qat). Maintainer: **Yousof Al-Ali Al-Malkawi** (يوسف العلي الملكاوي), **STEADYWRK** / SteadyWrk.

This directory holds native-language engineering READMEs. English remains the repository root [README](../../README.md). These pages do not replace the claim register, the threat model, or the proof specification.

## Language switcher

| Language | Locale | Document |
| --- | --- | --- |
| English | `en` | [Repository README](../../README.md) · [canonical site](https://qat.steadywrk.app) |
| العربية | `ar` | [README.ar.md](README.ar.md) · [ar.html](ar.html) |
| 简体中文 | `zh-CN` | [README.zh-CN.md](README.zh-CN.md) · [zh-CN.html](zh-CN.html) |
| 日本語 | `ja` | [README.ja.md](README.ja.md) · [ja.html](ja.html) |
| 한국어 | `ko` | [README.ko.md](README.ko.md) · [ko.html](ko.html) |
| Deutsch | `de` | [README.de.md](README.de.md) · [de.html](de.html) |
| Français | `fr` | [README.fr.md](README.fr.md) · [fr.html](fr.html) |
| Español | `es` | [README.es.md](README.es.md) · [es.html](es.html) |
| Português (Brasil) | `pt-BR` | [README.pt-BR.md](README.pt-BR.md) · [pt-BR.html](pt-BR.html) |

## Crawler files

- [hreflang-snippet.html](hreflang-snippet.html) — reciprocal `rel="alternate"` / `hreflang` tags for the nine language surfaces.
- [index.html](index.html) — HTML language hub for crawlers that need a page with return annotations.
- [sitemap-i18n.xml](sitemap-i18n.xml) — sitemap of the canonical site and the locale HTML pages.
- [llms-i18n.txt](llms-i18n.txt) — machine-readable summary for search and AI crawlers.

## What every locale states

- Default-deny mediation of agent tool calls, with a receipt written for the decision.
- SHA-256 content addressing on the receipt / ledger path; the signed Sijill `.qat-proof` also uses BLAKE3 and Ed25519.
- Offline verification: `qat proof verify`.
- Honest limits: not a kernel sandbox; mapping to a control framework is not a certification; `qat kill` is not a shipped CLI command in the current tree.
- No ranking, “secure”, or certification claim.

## Core English references

[QUICKSTART](../QUICKSTART.md) · [COMMANDS](../COMMANDS.md) · [QAT PROOF SPEC](../QAT_PROOF_SPEC.md) · [THREAT MODEL](../THREAT_MODEL.md) · [CONTROL MAPPING](../CONTROL_MAPPING.md) · [ENTERPRISE](../ENTERPRISE.md) · [MCP](../../mcp/README.md) · [CLAIMS](../CLAIMS.md)
