# Aegis Authorization Binding (optional preview)

**Status:** implemented as an **optional** preview feature in `qat-aegis` and `qat aegis`
(branch `feat/aegis-auth-binding`). It is not mandatory, not a standard, not independently
audited, and not required for existing bundles. No DPoP, OAuth, WAG token issuance or Agent
Passport issuance is implemented. The full profile proposed in
[`launch/WAG_PASSPORT_CHALLENGE.md`](launch/WAG_PASSPORT_CHALLENGE.md)
(`qat-authorization-binding/1` / receipt v2 with nonce, expiry, DPoP and cross-call chains)
is **not** what this page describes; this is a deliberately small hash commitment.

**See also:** [AEGIS.md](AEGIS.md) · [AEGIS_CLAIMS.md](AEGIS_CLAIMS.md) · [FRONTIER_STACK.md](FRONTIER_STACK.md) · [WAG + Agent Passport challenge](launch/WAG_PASSPORT_CHALLENGE.md). **Evidence:** `qat-aegis` 48 tests passed (22 unit + 15 integration + 11 composition) plus CLI smoke; existing unbound bundles still verify with 14 checks.

## What the binding records

An Aegis receipt can optionally carry:

```json
"authorization": {
  "schema": "qat-aegis.authorization-binding/1",
  "kind": "wag-token",
  "algorithm": "sha-256",
  "digest": "<64 lowercase hex characters>",
  "action_id": "action-1",
  "issuer": "issuer"
}
```

| Field | Meaning |
|---|---|
| `schema` | Must be `qat-aegis.authorization-binding/1`. |
| `kind` | `wag-token` or `agent-passport` (exact lowercase). Names what was hashed, not a validation result. |
| `algorithm` | Must be `sha-256`. |
| `digest` | SHA-256 of the authorization artifact (token or passport bytes), 64 lowercase hex. |
| `action_id` | Optional operator metadata (1–256 characters after trimming). Not verified against the artifact. |
| `issuer` | Optional operator metadata (1–256 characters after trimming). Not verified against the artifact. |

`action_id` and `issuer` are omitted when absent. Inputs are trimmed; `kind` and `digest` are
also lowercased on construction and on verifier expectations. A stored binding is validated
as-is: uppercase or padded digests, unknown kinds/algorithms and out-of-bounds metadata fail.

Because the field is optional and skipped when absent, receipts without it serialize exactly
as before and keep the same content ids. When present, it is covered by
`EffectReceipt::compute_id`, the signed transaction node, the Sijill proof and ledger anchors:
changing the binding after sealing breaks `receipt-id` and `transaction-node`.

## Run with a binding

The digest is the **SHA-256 of the token/passport artifact**, never the raw value. Aegis
receives and records only the digest and the optional metadata.

```powershell
# Hash the exact artifact bytes yourself; keep the raw token out of command lines and receipts.
$digest = (Get-FileHash -Path .\wag-token.jwt -Algorithm SHA256).Hash.ToLower()

qat aegis run --workspace .\ws --home .\qat-home `
  --auth-kind wag-token --auth-digest $digest `
  --auth-action-id action-1 --auth-issuer issuer `
  --json -- cmd.exe /C "echo // change>>src\lib.rs"
```

```bash
digest=$(sha256sum wag-token.jwt | cut -d' ' -f1)
qat aegis run --workspace ./ws --home ./qat-home \
  --auth-kind agent-passport --auth-digest "$digest" \
  --auth-action-id action-1 --auth-issuer issuer \
  --json -- /bin/sh -c 'printf "// change\n" >> src/lib.rs'
```

All `--auth-*` flags are optional. If any is supplied, both `--auth-kind` and `--auth-digest`
are required; metadata-only flags are refused. Invalid kinds or digests fail before execution.
Non-JSON run output adds one line when a binding was recorded:

```text
   auth      kind=wag-token digest=5b47…5021 action_id=action-1 issuer=issuer
```

## Verify, including strict mode

Ordinary verification is unchanged for unbound bundles: **14 checks**, no
`authorization-binding` check. A bound receipt adds one `authorization-binding` check and
reports **15 checks**; this is still valid without any expectations. The existing `schemas`
check also validates the binding structure and says whether a binding is present or absent.

Strict mode adds requirements to the verifier. `--expect-auth-kind` and
`--expect-auth-digest` imply `--require-auth-binding`.

```powershell
# Ordinary: a bound receipt verifies with 15 checks and valid=true.
qat aegis verify --json --public-key <64-hex-ledger-key> .\bound.aegis.json

# Strict: require a binding and match the expected kind and digest.
qat aegis verify --json `
  --require-auth-binding --expect-auth-kind wag-token --expect-auth-digest $digest `
  --public-key <64-hex-ledger-key> .\bound.aegis.json

# Strict against an unbound bundle: fails (exit 1) with authorization-binding failed.
qat aegis verify --require-auth-binding .\unbound.aegis.json
```

- Bound, matching expectations: exit 0, `valid: true`, 15 checks.
- Bound, wrong kind and/or digest: exit 1, `authorization-binding` fails with a mismatch
  detail, and the issue is listed under `issues`.
- Unbound, strict mode: exit 1, 15 checks, `authorization-binding` fails
  (`an authorization binding is required but the receipt carries none`).
- Unbound, ordinary mode: exit 0, `valid: true`, 14 checks.
- Tampered binding digest after sealing: exit 1; `receipt-id` and `transaction-node` fail
  (the digest is still structurally valid, so the binding check alone does not catch it).

Pinning `--public-key` is independent of the binding: it authenticates the ledger key.
Without a pin the report says `self-consistent`.

## What it does NOT prove

- **A hash binding, not token validation.** Aegis never parses or validates the WAG token or
  Agent Passport: no signature, issuer, audience, scope, expiry, revocation or
  proof-of-possession check runs here. A matching digest only proves the signed receipt names
  that SHA-256 digest.
- **No authorization decision.** A valid binding does not prove the authorization existed at
  execution time, covered this action, or was sufficient; the recorder/host is trusted.
- **`action_id` / `issuer` are unverified metadata.** They are signed as part of the receipt
  but not checked against the token or passport.
- **Not DPoP/OAuth/WAG issuance, not hardware attestation, not a cross-call chain.** None of
  those are implemented by this change.
- **Optional unless the verifier asks.** Producers may omit the binding; existing unbound
  bundles still verify normally. Only a verifier using strict flags can demand it, and a
  consumer that ignores the flags does not enforce it.
- **Only the digest is stored**, so the raw token/passport is not exposed by the receipt, but
  a low-entropy secret could still be guessable from its digest.

## Relation to the WAG / Agent Passport challenge

[`launch/WAG_PASSPORT_CHALLENGE.md`](launch/WAG_PASSPORT_CHALLENGE.md) proposes a fuller
post-execution receipt binding (C1). This implementation is the minimal optional preview:
kind + SHA-256 digest + optional metadata, signed into the existing receipt, with strict
verifier flags. It does not implement the draft `qat-authorization-binding/1` profile or the
receipt-v2 fields (nonce, expiry, DPoP thumbprint, challenge/response, cross-call causal
chain); those remain proposed, not shipped. It is not an IETF standard, not mandatory
deployment, and not an independent audit result.
