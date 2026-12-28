"""QAT authority-at-execution profile prototypes (experimental).

Modules:
  jcs         - QAT canonical JSON (RFC 8785-style subset; no floats)
  jose        - ES256 JWS compact helpers + JWK thumbprints (pure Python P-256)
  dpop_body   - qat-dpop-body/v1: DPoP proof bound to the exact request body
  wag         - draft-style WAG assertion validation against pinned issuer keys
  delegation  - attenuating delegation-chain verifier (QAT profile)
"""

__all__ = ["jcs", "jose", "dpop_body", "wag", "delegation"]
