# QAT Shield evidence pack — framework mapping

**Maintainer:** Yousof Al-Ali Al-Malkawi · STEADYWRK  
**Canonical URL:** [https://qat.steadywrk.app](https://qat.steadywrk.app)  
**Retrieved / mapped:** 2026-12-21  
**Disclaimer:** quotations identify the source sentence. A `supports_in_part`
row means a Shield receipt or demo command bears on that sentence. It is not
compliance, certification, or legal advice.

Reproduce the artefacts:

```bash
qat demo --attack-sim --non-interactive --receipts-out shield-receipts.json
qat shield verify --receipts shield-receipts.json
python docs/compliance/verify_receipts.py shield-receipts.json
```

## Receipt fields used below

`tool`, `action`, `target`, `verdict`, `blocked`, `status`,
`jsonrpc_error_code`, `reason`, `arguments_sha256`, `decision_hash`,
`kill_switch`, `prev_hash`, `receipt_hash`.

Runtime intervention is the Shield kill-switch: after it is engaged, a
previously allowed `read_file` is denied and the receipt records
`kill_switch: true`.

---

## NCA AICG-1:2026

**Document:** National Cybersecurity Authority, *AI Cybersecurity Guidelines
(AICG-1:2026)*.  
**Sources:** [NCA news, 5 July 2026](https://nca.gov.sa/en/news/ai-cybersecurity-guidelines/);
English public text on the Istitlaa consultation page.  
**Legal status:** NCA states the guidelines are not mandatory. They are
recommended practices for entities that adopt AI, including generative and
agentic systems.

| ID | Quoted guideline | Shield / receipt fields | Verdict | Does not show |
| --- | --- | --- | --- | --- |
| 1-2-7 | "Implement a graduated autonomy to increase AI agent independence, ensuring continuous human oversight and oversight to monitor and understand cybersecurity-related decisions and actions." | `verdict`, `reason`, `kill_switch` | supports_in_part | continuous organisational oversight staffing |
| 2-4-4 | "Develop guardrails to detect and prevent malicious input, unauthorized actions, sensitive information disclosure and any other cybersecurity threats and ensure testing before production use and after material changes." | blocked `.env` / AWS-key and SSRF beats; `arguments_sha256` | supports_in_part | production change-control or a full guardrail test programme |
| 2-7-2 | "Conduct AI system testing through different methods such as red teaming and adversarial evaluation and validate human override." | `qat demo --attack-sim`; kill-switch beat | supports_in_part | an independent red-team engagement |
| 2-8-1 | "Log and monitor cybersecurity-relevant AI components logs, including authentication and access events, privileged actions, dataset and knowledge source access, prompt configuration changes, plugin and tool invocations." | `tool`, `action`, `target`, `decision_hash` | supports_in_part | authentication logs or prompt-configuration history |
| 2-8-2 | "Log and monitor actions taken by AI systems and cybersecurity-relevant events, including data uploads and downloads, and AI-initiated actions that may impact the confidentiality, integrity or availability." | blocked `run_shell`, exfil, SSRF receipts | supports_in_part | actions that bypass the mediated `tools/call` path |
| 2-8-3 | "Protect, retain and analyze cybersecurity-relevant AI-related logs to support compliance, cybersecurity incident response, investigations and vulnerability remediation." | `prev_hash` + `receipt_hash`; `qat shield verify` | supports_in_part | retention period, SIEM, or investigation case files |

---

## EU AI Act

**Document:** Regulation (EU) 2024/1689, consolidated text as at 27 July 2026
([EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27/eng)).  
**Application note:** Chapter III high-risk duties are not treated here as
already in force for every deployer. Existing QAT control mapping records
application dates of 2 December 2027 (Annex III) and 2 August 2028 (Annex I).
This pack does not decide whether a system is high-risk.

| Article | Quoted text | Shield / receipt fields | Verdict | Does not show |
| --- | --- | --- | --- | --- |
| 12(1) | "High-risk AI systems shall technically allow for the automatic recording of events (logs) over the lifetime of the system." | every demo beat writes a receipt and a signed ledger node | supports_in_part | lifetime retention or Article 12(3) biometric-specific fields |
| 12(2) | logging shall enable recording of events relevant for identifying risk situations, post-market monitoring, and operation monitoring | `blocked`, `reason`, `kill_switch` | supports_in_part | post-market monitoring process |
| 14(1) | high-risk systems shall be designed so they can be effectively overseen by natural persons during use | operator-run demo and kill-switch | supports_in_part | a human-machine interface deployed in production |
| 14(4)(e) | persons assigned oversight shall be able "to intervene in the operation of the high-risk AI system or interrupt the system through a 'stop' button or a similar procedure that allows the system to come to a halt in a safe state." | kill-switch denies the next mediated call; receipt `kill_switch: true` | supports_in_part | halt of in-flight work outside the Shield gate |
| 15(5) | "High-risk AI systems shall be resilient against attempts by unauthorised third parties to alter their use, outputs or performance by exploiting system vulnerabilities." | blocked prompt-injection tool escalation and SSRF | supports_in_part | model-weight or training-data poisoning controls |

---

## NIST AI RMF 1.0

**Document:** NIST AI Risk Management Framework 1.0, 26 January 2023.  
**Note:** the 9 December 2026 SI RMF 2.0 text is a draft and is not the quoted
source.

| Function | Framework intent | Shield evidence | Verdict | Does not show |
| --- | --- | --- | --- | --- |
| GOVERN | cultivate a culture of risk management; policies, accountability, roles | documented default-deny policy; operator kill-switch; named maintainer | supports_in_part | board policy or workforce training records |
| MAP | establish context; categorise the system; identify risks | demo enumerates destructive shell, secret exfil, SSRF, prompt-injection escalation | supports_in_part | organisation-specific impact assessment |
| MEASURE | analyse, assess, track identified risks | deterministic allow/block outcomes; SHA-256 verify `PASS` / tamper `FAIL` | supports_in_part | statistical evaluation of a live model |
| MANAGE | prioritise and act on mapped risks; respond and recover | blocked calls never execute; kill-switch stops later mediated calls; receipts remain verifiable | supports_in_part | incident-response playbooks or recovery SLAs |

---

## SOC 2 CC7 / CC8

**Document:** AICPA 2017 Trust Services Criteria with revised points of focus
2022. Criterion sentences below follow the published TSC wording used in the
2022 points-of-focus edition. A mapping is not a SOC 2 report.

| Criterion | Quoted text | Shield / receipt fields | Verdict | Does not show |
| --- | --- | --- | --- | --- |
| CC7.2 | "The entity monitors system components and the operation of those components for anomalies that are indicative of malicious acts, natural disasters, and errors affecting the entity's ability to meet its objectives; anomalies are analyzed to determine whether they represent security events." | blocked attack receipts; `reason` | supports_in_part | entity monitoring coverage or SIEM alerting |
| CC7.3 | "The entity evaluates security events to determine whether they could or have resulted in a failure of the entity to meet its objectives (security incidents) and, if so, takes actions to prevent or address such failures." | deny + kill-switch | supports_in_part | incident classification records |
| CC8.1 | "The entity authorizes, designs, develops or acquires, configures, documents, tests, approves, and implements changes to infrastructure, data, software, and procedures to meet its objectives." | receipt `arguments_sha256` / chain verify can show whether an evidence file changed | supports_in_part | the entity's SDLC, approvals, or production change tickets |

CC7.1 change-detection points of focus mention file-integrity monitoring. The
SHA-256 chain is a file-integrity check for the receipt bundle. It is not a
complete CC7.1 programme.

---

## ISO/IEC 42001

**Document:** ISO/IEC 42001:2023, *Information technology — Artificial
intelligence — Management system*.  
**Note:** Annex A controls are a reference set. Certification is a separate
audit. Quotations below follow the published control titles and the Annex B
guidance sentences retrieved for this pack.

| Control | Text used | Shield evidence | Verdict | Does not show |
| --- | --- | --- | --- | --- |
| A.6.2.6 | "The organization shall define and document the necessary elements for the ongoing operation of the AI system. At the minimum, this should include system and performance monitoring, repairs, updates and support." | demo records allow/deny outcomes for mediated calls | supports_in_part | an operated monitoring programme |
| A.6.2.8 | "The organization shall determine at which phases of the AI system life cycle, record keeping of event logs should be enabled, but at the minimum when the AI system is in use." | receipt bundle + signed `.qat-proof` from the demo | supports_in_part | retention schedule |
| B.6.2.8 | logging should support "traceability of the AI system's functionality" and detection of operation outside intended conditions | `prev_hash` chain; blocked out-of-policy calls | supports_in_part | production telemetry outside Shield |
| B.9.3 | human oversight can include "having authority to override decisions made by the AI system" | kill-switch override of a previously allowed read | supports_in_part | trained oversight staff |

ISO/IEC 42001 Annex A has no control titled "human oversight". B.9.3 is
implementation guidance for responsible-use objectives.

---

## Sample verification transcript

A clean sample bundle ships at
[`sample-receipt-bundle.json`](sample-receipt-bundle.json). Verify it with:

```bash
python docs/compliance/verify_receipts.py docs/compliance/sample-receipt-bundle.json
```

Expected first line: `PASS`.

The sample is one recorded demo run. Decision hashes include an ephemeral
scope-token id, so a fresh `qat demo --attack-sim` writes a new bundle that
still verifies with the same commands.

Unpinned verification is consistency-only. Pin `--expected-head` from an
independent channel when the reader needs authenticity, not just an intact
hash chain. The chain is tamper-evident against unrecomputed edits; it is not
a signature.
