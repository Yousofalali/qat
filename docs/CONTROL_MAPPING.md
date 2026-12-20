# Control mapping

`qat controls --proof FILE` maps one verified `.qat-proof` onto provisions quoted in [`standards/controls/mapping.json`](../standards/controls/mapping.json). `qat dossier` includes the same mapping as an HTML section.

The mapping is a data file. Changing a quotation, a source date, or a rule does not require a code change. `--mapping FILE` loads a replacement file. The binary also embeds the file that shipped with it.

## What a row contains

For each provision the report records:

- the quoted text, and the Arabic text when the mapping stores it;
- the document, article or control number, and version or date;
- the source URL, retrieval date, and file hash when the source file was hashed;
- which proof fields bear on the provision;
- a verdict: `satisfies`, `supports_in_part`, or `does_not_address`;
- what the proof does not show.

The shipped mapping never sets a ceiling of `satisfies`. A tool-call proof can support part of a logging or integrity sentence. It cannot show secure storage, retention, completeness, model logs, user prompts, or that a legal duty applies.

## Commands

```bash
qat proof verify session.qat-proof --public-key <64-hex>
qat controls --proof session.qat-proof --public-key <64-hex> --json --html controls.html
qat dossier --proof session.qat-proof --out dossier.html
```

`qat controls` verifies the proof before it writes a report. A tampered proof produces no mapping.

Without `--public-key`, verification shows that the proof is internally consistent under the key embedded in it. That is not proof of the operator's identity. Pin the key when the reader needs that binding.

## Frameworks in the 2026-12-20 mapping

| Framework | Version used | What the mapping does not claim |
| --- | --- | --- |
| CBJ AI Framework | Version 1.0 – July 2025 | Guidance that uses "should". The tamper-evident sentence is mapped only in part: the exported proof is hash-chained and signed; the proof does not show secure storage. Arabic text is OCR of the official Arabic PDF and is labelled as OCR. |
| AIUC-1 | Release of 15 October 2026 | E015 is mandatory inside that standard. E015.4 (tamper-evident, independently verifiable logs) is optional ("May include"). A mapping is not an AIUC-1 certification. |
| EU AI Act | Consolidated text as at 27 July 2026 | Article 12 requires automatic recording of events. The quoted text does not require tamper-evidence. As of 20 December 2026, Chapter III Sections 1–3 apply from 2 December 2027 (Annex III) and 2 August 2028 (Annex I). The rows do not treat those duties as already in force. |
| NIST AI RMF | AI RMF 1.0, 26 January 2023 | The 9 December 2026 SI RMF 2.0 text is a draft and is not the quoted source. |
| OWASP Top 10 for Agentic Applications | 2026, December 2025 | Awareness guidance. Most categories are `does_not_address`. |
| SOC 2 Trust Services Criteria | 2017 TSC with revised points of focus 2022 | Criterion sentences were checked against a 2022 red-lined reproduction because the AICPA PDF was not retrieved. A mapping is not a SOC 2 report. |

Jordan PDPL, Saudi PDPL and UAE PDPL are named on the enterprise page and are not in this mapping file yet.

## Limits

- Raw tool arguments are not stored. Proxy call records keep digests. A `tool_result` node is the child response, and the mapping does not count it as a decision.
- The sample proof in `docs/wasm/sample.qat-proof` has decision records without the full proxy field set. Rows that need `arguments_digest` or `component=qat-proxy` come out `does_not_address` for that file.
- The mapping does not decide whether a framework applies to a particular organisation.
