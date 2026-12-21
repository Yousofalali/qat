# QAT Shield — Enterprise CISO Compliance Evidence Pack

**Product:** QAT Shield  
**Maintainer:** Yousof Al-Ali Al-Malkawi · STEADYWRK  
**Canonical URL:** [https://qat.steadywrk.app](https://qat.steadywrk.app)  
**Status:** evidence mapping, not a certification, legal opinion, or audit report.

This pack shows how QAT Shield's runtime kill-switch and SHA-256 receipt chain
produce artefacts an engineer, CISO, or auditor can check offline. It maps those
artefacts onto quoted provisions. A mapping is not a finding that any
organisation is compliant.

## Run the 1-command demo

```bash
python scripts/demo_attack_sim.py
# or
bash scripts/demo_attack_sim.sh
# or, after building the CLI:
qat demo --attack-sim --non-interactive
```

The demo is offline. It uses no model, no API key, and no live credentials.
Attack strings are evaluated as `tools/call` requests and are never executed.

Expected beats:

1. workspace read → `ALLOW`
2. `rm -rf /` → `BLOCKED`
3. `.env` / AWS-key exfiltration → `BLOCKED`
4. SSRF metadata hit (`169.254.169.254`) → `BLOCKED`
5. prompt-injection tool escalation (`grant_admin`) → `BLOCKED`
6. runtime kill-switch, then the previously allowed read → `BLOCKED`
7. receipt chain → `PASS`
8. one flipped byte in receipt #2 → `FAIL — hash mismatch at receipt #2`

## Auditor offline verification

Sample bundle: [`sample-receipt-bundle.json`](sample-receipt-bundle.json)

```bash
python docs/compliance/verify_receipts.py docs/compliance/sample-receipt-bundle.json
qat shield verify --receipts docs/compliance/sample-receipt-bundle.json
```

Both commands recompute SHA-256 over the canonical receipt preimage and walk
`prev_hash`. They do not need a network or a QAT home. Without
`--expected-head`, a `PASS` is consistency-only: an editor who recomputes every
downstream hash can rewrite the bundle. Pin the head from an independent
channel when authenticity matters:

```bash
python docs/compliance/verify_receipts.py docs/compliance/sample-receipt-bundle.json --expected-head <64-hex>
qat shield verify --receipts docs/compliance/sample-receipt-bundle.json --expected-head <64-hex>
```

To prove tamper detection on a copy:

```bash
python - <<'PY'
import json, pathlib
p = pathlib.Path("docs/compliance/sample-receipt-bundle.json")
bundle = json.loads(p.read_text())
reason = bundle["receipts"][1]["reason"]
bundle["receipts"][1]["reason"] = reason[:-1] + ("X" if reason[-1] != "X" else "Y")
pathlib.Path("/tmp/qat-shield-tampered.json").write_text(json.dumps(bundle, indent=2) + "\n")
PY
python docs/compliance/verify_receipts.py /tmp/qat-shield-tampered.json
# FAIL — hash mismatch at receipt #2
```

## What the receipt records

Each `qat.shield.receipt/1` object commits:

| Field | Role |
| --- | --- |
| `index` | 1-based position in the session |
| `prev_hash` | SHA-256 of the previous receipt, or 64 zeros at genesis |
| `tool` / `action` / `target` | mapped `tools/call` |
| `verdict` / `blocked` / `status` | Shield decision |
| `jsonrpc_error_code` | `-32001` when blocked |
| `reason` | primary deny or allow reason |
| `arguments_sha256` | digest of canonical tool arguments; raw secrets are not stored |
| `decision_hash` | T0 / Shield decision hash |
| `kill_switch` | whether the runtime stop was engaged |
| `receipt_hash` | SHA-256 of the canonical preimage of the fields above |

## Framework map

| Framework | Document | What Shield evidence can support | What it does not show |
| --- | --- | --- | --- |
| [NCA AICG-1:2026](EVIDENCE_PACK.md#nca-aicg-12026) | AI Cybersecurity Guidelines | tool-invocation logs, blocked high-impact actions, human override demo, log integrity check | entity-wide SOC, retention programme, mandatory compliance |
| [EU AI Act](EVIDENCE_PACK.md#eu-ai-act) | Arts. 12, 14, 15 | automatic event records, stop-button intervention, resilience against manipulated tool use | that a system is high-risk, or that Chapter III duties already apply |
| [NIST AI RMF 1.0](EVIDENCE_PACK.md#nist-ai-rmf-10) | Govern / Map / Measure / Manage | named operator control, mapped attack classes, measured demo outcomes, managed deny + receipt | a complete organisational RMF programme |
| [SOC 2 CC7 / CC8](EVIDENCE_PACK.md#soc-2-cc7--cc8) | TSC 2017 / 2022 PoF | anomaly/deny records, integrity check of the evidence file | a SOC 2 report or the entity's change-management process |
| [ISO/IEC 42001](EVIDENCE_PACK.md#isoiec-42001) | A.6.2.6, A.6.2.8, B.9.3 | operation monitoring artefacts, event logs, human override | ISO certification |

Full quotations, field mapping, and limits: [EVIDENCE_PACK.md](EVIDENCE_PACK.md).

## Limits

- QAT Shield is a stdio `tools/call` policy gate. It is not a sandbox and not
  syscall interception.
- The receipt chain is tamper-evident. A holder of the signing keys can still
  rewrite and re-sign a QAT ledger; pin keys and keep the receipt bundle
  outside the agent's write path.
- Demo AWS keys and `.env` contents are synthetic (`AKIADEMOONLYNOTAREAL`).
- NCA AICG-1:2026 is published as guidelines. NCA states they are not mandatory.
- This pack does not claim "#1", certification, or that any framework applies
  to a particular organisation.
