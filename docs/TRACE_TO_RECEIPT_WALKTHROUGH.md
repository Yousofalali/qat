# Trace → receipt walkthrough (experimental bridge)

**Verified locally on Windows, 2026-12-28, against QAT commit `53c94f0` plus local experimental CLI changes.** This shows how an observability trace can point at a real QAT Aegis effect receipt and how an operator checks the receipt instead of trusting a log line.

> **Boundary:** `tools/qat-otel` emits a minimal OTLP/JSON-shaped document with a `qat.aegis.effect` span and `qat.*` attributes only. It is **not** an OpenTelemetry SDK/exporter, is not sent to a collector, claims no GenAI semantic-convention conformance, and omits trusted timestamps. Trace/span IDs are deterministic linkable identifiers, not anonymization. Verification below is self-consistent under the bundle's embedded ledger key; pin the public key out of band for authenticity.

## 1. Start from a real Aegis bundle

```powershell
cd qat
cargo build -p qat-cli --bin qat
.\target\debug\qat.exe aegis verify examples\aegis-demo\allowed.aegis.json --json
```

The repository sample bundle is the allowed demo transaction; the verifier recomputes the before/after roots and policy verdict and checks the bundle signature.

## 2. Project the receipt into a trace-shaped document

```powershell
python tools\qat-otel\aegis_to_otel.py `
  examples\aegis-demo\allowed.aegis.json `
  --qat-bin .\target\debug\qat.exe `
  -o out\allowed.otel.json
```

Exit status 0 and output file produced. The generated document contains a single `resourceSpans[0].scopeSpans[0].spans[0]` named **`qat.aegis.effect`** with 33 QAT-namespaced attributes. Observed correlation values on this run:

| Attribute | Observed value |
|---|---|
| `qat.aegis.receipt.schema` | `qat-aegis.receipt/1` |
| `qat.aegis.receipt.id` | `588d0083fc89d68c780144e2506ef6f0bdc636e5610b61a76e9dc5952958d2bf` |
| `qat.aegis.receipt.digest.sha256` | `56bcb003be3602aeb8bec66f97ab792d427f9a633725ff6121f8583c1577ca42` |
| `qat.aegis.receipt.digest.bytes` | `34336` |
| `qat.aegis.effect.root.sha256` | `7c5c096e7dca77b6c03cc5d122a3cb9d0dae7c528807f5203567bc314348d55b` |
| `qat.aegis.verification.status` | `verified` |
| `qat.aegis.verification.method` | `qat aegis verify --json` |
| `qat.aegis.verification.mode` | `self-consistent` |
| `qat.aegis.verification.key_pinned` | `False` |
| `qat.aegis.verification.checks_passed / checks_total` | `14 / 14` |
| `qat.aegis.tamper.check` | `passed` |
| trace/span IDs | `traceId=ba1073121a3dc4f882fdc5988f19d61b`, `spanId=d401a6bc81c9d1e0` |

The span deliberately has no `startTimeUnixNano`/`endTimeUnixNano`; `qat.aegis.span.timestamps` is `"omitted"`. Producer-reported creation time is carried separately as `qat.aegis.receipt.created_at_us` and is not trusted wall time.

## 3. How an operator uses it

1. In an observability UI/export that has imported these attributes, locate a trace/span whose `qat.aegis.verification.status` is `verified` and whose `qat.aegis.verification.key_pinned` is true (after pinning). Treat `structural_only` or `key_pinned=false` as weaker evidence.
2. Click/open the stored bundle referenced by the receipt id/digest. Never rely on the span's summary values alone; they are correlation hints.
3. Re-run verification locally with the expected public key:

```powershell
.\target\debug\qat.exe aegis verify <bundle.aegis.json> --public-key <PINNED_64_HEX> --json
```

4. Compare the recomputed receipt digest and effect root against both the bundle and the span attributes. Any mismatch is a failed correlation; do not silently prefer the trace.

## 4. Same receipt as an in-toto Statement-shaped export

```powershell
python tools\qat-intoto\aegis_to_intoto.py `
  examples\aegis-demo\allowed.aegis.json `
  --qat-bin .\target\debug\qat.exe `
  -o out\allowed.intoto.json
```

Observed output: `_type = https://in-toto.io/Statement/v1`, `predicateType = https://qat.steadywrk.app/attestation/aegis-receipt/v2`, one subject. This is an unsigned Statement-shaped mapping, **not official in-toto conformance or a signed attestation**.

## 5. What this walkthrough does not prove

- It does not prove the agent's action was authorized, intended, safe or morally right.
- It does not prove an effect outside mediated local regular files.
- With `key_pinned=false`, a compromised recorder holding its own signing key can produce a self-consistent false story. Pin the key out of band; later anchor/attestation work is separate.
- It does not send telemetry anywhere and does not modify an OpenTelemetry collector.

## 6. Next implementation gap

`qat-scitt` crosswalk is in `docs/SCITT_CROSSWALK.md`. A future encoder + negative vectors + trusted anchor remain unshipped; do not label these outputs SCITT-conformant, OTel-conformant or in-toto-certified.
