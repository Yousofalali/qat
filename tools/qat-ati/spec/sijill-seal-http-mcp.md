# Sijill Seal over HTTP and MCP — draft standard v0.1

The Sijill Seal is the HTTPS lock icon for the agentic web: a compact,
offline-verifiable badge over one decision or receipt.

## 1. Envelope

```json
{
  "schema": "qat-sijill.seal/v1",
  "ts": "2026-12-28T00:00:00Z",
  "receipt_id": "<hex>",
  "proof_head": "<hex|null>",
  "verdict": "ALLOW | BLOCK | RECOMPUTED | DISPUTABLE | …",
  "policy_hash": "<hex>",
  "key_id": "<issuer key id>",
  "signature_b64": "<Ed25519 over canonical body>",
  "pq_signature_b64": "<optional ML-DSA-65 over same body>",
  "pq_alg": "ml-dsa-65"
}
```

Canonicalization: RFC 8785-style sorted-key JSON (integer/string domain).
Verification is offline: no service call required.

## 2. HTTP transport

- Request header: `X-QAT-Sijill-Seal: <base64url(JSON seal)>` — a service
  receiving an agent request verifies the seal against the pinned issuer key
  before honoring it.
- Response header: same name on tool results, so a client can prove what the
  server executed.
- Status mapping: `VERIFIED` = accept; `SIGNATURE_INVALID` = 401; `REVOKED` =
  410; `UNKNOWN` = 511 Network Authentication Required.

## 3. MCP transport

- `initialize` advertises `capabilities.tools.seal = true`.
- `tools/call` responses carry the seal in `result.structuredContent` under
  `X-QAT-Sijill-Seal`, plus `verdict` and `receipt_id`.
- A gate-refused call returns `error.code = -32001` with the seal attached.

## 4. Revocation

Verifiers keep a signed, periodically refreshed revocation set keyed by
`receipt_id`; a seal for a revoked receipt reports `REVOKED` regardless of
signature validity. Realtime revocation is a separate signed channel (see
`src/transparency.mjs` revocation entries and the ATI manifest).

## 5. What a seal does not mean

A verified seal proves the issuer signed this decision/receipt under this
policy hash, and (optionally) that a post-quantum signature holds. It does
not prove the real-world claim inside the receipt is true; that is the
effect-recomputation layer's job.
