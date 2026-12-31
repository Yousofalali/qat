# qat-authority — body-bound DPoP, WAG-shaped assertions, attenuating delegation

**Status: experimental Python prototype; test keys only; not a production
authorization server and not conformance to MCP DPoP, the WAG draft, or the
WIMSE delegation draft.** Pure Python (standard library only) so every vector
runs anywhere.

This closes three "authority at the execution moment" gaps recorded in the QAT
frontier review:

1. **`qat-dpop-body/v1`** — RFC 9449 / the MCP DPoP profile bind `htm`, `htu`
   and the token's `ath`, but deliberately do **not** bind the request body. A
   captured proof + token can be replayed within the ±5-minute window with a
   different JSON-RPC body. This profile adds `qat_profile`, `body_sha256`
   (base64url SHA-256 of the exact on-wire body bytes) and optional
   `jsonrpc_sha256` (`sha256("qat.mcp.jsonrpc/v1\n" + JCS(parsed_request))`).
   The gate recomputes both against the bytes it is about to forward; a proof
   replayed with a different body fails `dpop.body`.
2. **WAG-shaped assertion validation** — `typ` must be `oauth-wag+jwt`; the
   verification key is pinned out-of-band (never a `jwk`/`jku`/`x5c` in the
   assertion); `iss` must be the pinned https issuer with no query/fragment;
   `sub`, `aud`, `exp`, `iat`, `jti` are checked; assertions are treated as
   **bearer credentials** made single-use by the gate (`wag.replay`);
   `nickname` is returned only as `display_nickname` and is never authorization
   input (`display_nickname_used_for_authorization: false`). Draft-style
   validation, not conformance to the unsettled WAG draft.
3. **Attenuating delegation chain** — modeled on
   `draft-asor-wimse-agent-delegation-chain-01` attenuation math:
   - the root token is signed by a pinned issuer key (`kid` → JWK);
   - each child is signed by the holder key in its parent's `cnf.jwk` and its
     `iss` must equal the parent's `sub`;
   - `par_hash = base64url(SHA-256(parent JWS signing input))` prevents
     splicing/re-parenting;
   - `del_depth` increments by exactly 1 and never exceeds `del_max_depth`,
     which may not increase along the chain;
   - `exp` may not increase; `aud` may not change; `iat` may not predate parent;
   - **scope**: every child token must be covered by a parent token (exact,
     or a segment-bounded trailing wildcard `prefix*` where `*` is preceded by
     `:` or `/` or is the whole token). `files:read:*` covers
     `files:read:docs/*` and `files:read:docs/a.md`, not `files:reader:x`.
     Malformed wildcards (`files:re*`, `files:**`) fail `delegation.scope`.
   - **constraints**: closed vocabulary `max_*`, `min_*`, `one_of_*`, `rank`.
     A parent constraint may not be dropped (`constraint_dropped`) or loosened
     (`max` must be `<=`, `min` >=, `one_of` a subset, `rank <=`); children may
     add new, tighter constraints.
   - verification returns root key id/thumbprint, leaf hash, chain hashes,
     effective scope + constraints and `effective_scope_digest`, and can
     evaluate a `requested_scope` at the leaf.

## Rejection codes (stable)

| Profile | Codes |
|---|---|
| dpop | `dpop.proof`, `dpop.typ`, `dpop.alg`, `dpop.jwk`, `dpop.sig`, `dpop.profile`, `dpop.jti`, `dpop.htm`, `dpop.htu`, `dpop.iat`, `dpop.body`, `dpop.ath`, `dpop.jkt`, `dpop.nonce`, `dpop.jsonrpc`, `dpop.replay` |
| wag | `wag.assertion`, `wag.typ`, `wag.alg`, `wag.key_source`, `wag.kid`, `wag.sig`, `wag.iss`, `wag.sub`, `wag.aud`, `wag.exp`, `wag.iat`, `wag.lifetime`, `wag.jti`, `wag.scope`, `wag.nickname`, `wag.replay` |
| delegation | `delegation.empty`, `delegation.token`, `delegation.typ`, `delegation.alg`, `delegation.key_source`, `delegation.kid`, `delegation.sig`, `delegation.claims`, `delegation.iat`, `delegation.exp`, `delegation.depth`, `delegation.depth_limit`, `delegation.cnf`, `delegation.constraint`, `delegation.constraint_unknown`, `delegation.constraint_dropped`, `delegation.constraint_widened`, `delegation.scope`, `delegation.scope_widened`, `delegation.par_hash`, `delegation.issuer`, `delegation.audience`, `delegation.jti`, `delegation.requested_scope` |

## Run the vectors

```powershell
python -m unittest discover -s tools\qat-authority\tests -v   # 54 tests
python tools\qat-authority\verify.py selftest --now 1800000000 > authority-selftest.json
```

Local selftest on 2026-12-28 (`--now 1800000000`): 0 unexpected accepts;
records:
- dpop `sha256:a391ac035ec3b002b66d0ffd939ba5a4ec1b13a8f1c107f35f3553eba33291fa`
- wag `sha256:ec19e2d400ed6ab73628fdc5238a3ddcf6fa3ed23826e1620ca088edee6fd118`
- delegation `sha256:c83f620fcf278931ab764157983a648eeb5d6b19cc1cec43520af9f9e55894df`

The 54 unit tests include the concrete negative vectors: altered body
(`dpop.body`), altered token (`dpop.ath`), wrong `htu`/`htm`, wrong JSON-RPC
arguments (`dpop.jsonrpc`), stale/future `iat`, duplicate `jti` replay,
`typ`/`alg none`/swapped keys, embedded private JWK, off-curve point, `jkt`
pin mismatch, nonce mismatch, WAG `typ`/`alg`/embedded key/unknown `kid`/
wrong key/wrong `iss`/`aud`/expiry/lifetime/replay/duplicate members, and for
delegation: splice/re-parent, scope widening/wildcard misuse, constraint
drop/widening, expiry extension, depth skip/increase/excess, wrong signer,
issuer, audience, `iat`, duplicate `jti`, unknown root `kid`, expired leaf and
oversized chain.

## CLI

```powershell
python tools\qat-authority\verify.py verify-dpop --proof proof.jwt --method POST `
  --url https://mcp.example/rpc --body request.bin --access-token-file token.txt `
  --jkt EXPECTED_JKT --nonce SERVER_NONCE --jsonrpc
python tools\qat-authority\verify.py verify-wag --assertion wag.jwt --jwks issuer-kid-map.json `
  --issuer https://as.example.com --audience https://mcp.example.com/rpc
python tools\qat-authority\verify.py verify-chain --tokens chain.json --jwks root-kid-map.json `
  --audience https://mcp.example.com/rpc --requested-scope files:read:docs/a.md
```

Each command prints a JSON record with `schema`, verified claims, digests and
`record_digest` (`sha256:` over canonical JSON) on success; on rejection it
prints `{"ok": false, "error": "<code>", "message": "..."}` and exits 1.

## Wiring note / honest limits

- **Not yet wired into the Rust receipt or the MCP proxy.** The intended use is
  for the gate to verify the proof/chain *before* dispatch and record the
  returned `record_digest` (plus `jkt`, `ath`, `body_sha256`, `htm`, `htu`,
  `iat`, `jti`, effective scope digest) in the in-flight record/receipt. Until
  that is wired, these are standalone verifiers only.
- Pure-Python P-256 is not constant-time and is for prototypes/tests only.
- `iat` window / replay cache are in-memory per process; a real gateway needs
  shared state or server nonces for multi-instance replay defense.
- Replay exclusion covers the acceptance window, not eternity.
- Delegation chains verify offline and cannot detect revocation; a parent
  token remains valid after it is attenuated (unbounded fan-out).
- Scope subsumption is a textual segment/wildcard model, not a semantic
  capability calculus.
- `JCS` covers the QAT subset (integers, no floats, UTF-16 key order, strict
  parse rejects duplicates/NaN); it is not claimed as full RFC 8785 conformance.
