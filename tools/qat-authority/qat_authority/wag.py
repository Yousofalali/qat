"""Draft-style Workload Authorization Grant (WAG) assertion validation.

Validates a compact JWS assertion with `typ=oauth-wag+jwt` against issuer keys
pinned out-of-band (never key material embedded in the assertion). Enforces
`jti` single-use at the gate. This is draft-style validation, not conformance
to any final WAG specification.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any
from urllib.parse import urlsplit

from .dpop_body import DpopReplayCache
from .errors import AuthorityError, WagError
from .jcs import sha256_canonical
from .jose import decode_jws, jwk_p256_thumbprint, verify_es256

WAG_TYP = "oauth-wag+jwt"
SCHEMA_VALIDATED = "qat-wag.validated/1"


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_https_issuer(iss: Any) -> str:
    if not isinstance(iss, str) or not iss:
        raise WagError("wag.iss", "iss must be a non-empty string")
    try:
        parts = urlsplit(iss)
    except ValueError as exc:
        raise WagError("wag.iss", "iss is not a valid URL") from exc
    if parts.scheme != "https" or not parts.netloc:
        raise WagError("wag.iss", "iss must be an https URL with a host")
    if parts.query or parts.fragment or parts.username or parts.password:
        raise WagError("wag.iss", "iss must not contain query, fragment or userinfo")
    return iss


def _parse_scopes(scope: Any) -> list[str]:
    if scope is None:
        return []
    if isinstance(scope, str):
        raw = scope.split()
    elif isinstance(scope, list) and all(isinstance(item, str) for item in scope):
        raw = list(scope)
        for item in raw:
            if len(item.split()) != 1:
                raise WagError("wag.scope", "list-form scope entries must be single tokens")
    else:
        raise WagError("wag.scope", "scope must be a space-delimited string or string list")
    return sorted(set(raw))


def validate_wag_assertion(
    assertion: Any,
    *,
    issuer_jwks: dict[str, dict[str, Any]],
    issuer: str,
    audience: str,
    replay_cache: DpopReplayCache,
    now: int | None = None,
    max_lifetime: int = 900,
    clock_skew: int = 60,
) -> dict[str, Any]:
    """Validate a WAG-shaped assertion as a bearer credential with single-use jti."""
    if now is None:
        now = int(time.time())
    try:
        parts = decode_jws(assertion)
    except AuthorityError as exc:
        raise WagError("wag.assertion", f"malformed assertion: {exc.message}") from exc
    header = parts.header
    if header.get("typ") != WAG_TYP:
        raise WagError("wag.typ", "assertion typ must be oauth-wag+jwt")
    if any(name in header for name in ("jwk", "jku", "x5c", "x5u")):
        raise WagError("wag.key_source", "assertion must not carry or reference its own key material")
    if header.get("alg") != "ES256":
        raise WagError("wag.alg", "assertion alg must be ES256")
    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in issuer_jwks:
        raise WagError("wag.kid", "assertion kid is not a pinned issuer key")
    pinned_jwk = issuer_jwks[kid]
    if not verify_es256(parts.signing_input, parts.signature, pinned_jwk):
        raise WagError("wag.sig", "assertion signature does not verify under the pinned issuer key")
    try:
        key_thumbprint = jwk_p256_thumbprint(pinned_jwk)
    except AuthorityError as exc:
        raise WagError("wag.kid", exc.message) from exc

    payload = parts.payload
    iss = _validate_https_issuer(payload.get("iss"))
    if iss != issuer:
        raise WagError("wag.iss", "assertion iss does not match the pinned issuer")
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub or len(sub) > 1024:
        raise WagError("wag.sub", "sub must be a non-empty opaque string")
    aud = payload.get("aud")
    if isinstance(aud, str):
        aud_ok = aud == audience
    elif isinstance(aud, list) and all(isinstance(item, str) for item in aud):
        aud_ok = audience in aud
    else:
        aud_ok = False
    if not aud_ok:
        raise WagError("wag.aud", "assertion audience does not include this resource")
    exp = payload.get("exp")
    iat = payload.get("iat")
    if not _is_int(exp) or not _is_int(iat):
        raise WagError("wag.exp", "exp and iat must be integers")
    if now >= exp:
        raise WagError("wag.exp", "assertion is expired")
    if iat > now + clock_skew:
        raise WagError("wag.iat", "assertion iat is too far in the future")
    if iat > exp or exp - iat > max_lifetime:
        raise WagError("wag.lifetime", "assertion lifetime exceeds the profile maximum")
    jti = payload.get("jti")
    if not isinstance(jti, str) or not (8 <= len(jti) <= 200):
        raise WagError("wag.jti", "jti must be a string of 8..200 characters")
    scopes = _parse_scopes(payload.get("scope"))
    nickname = payload.get("nickname")
    if nickname is not None and not isinstance(nickname, str):
        raise WagError("wag.nickname", "nickname must be a display string when present")

    # WAG assertions are bearer credentials: the gate makes the jti single-use
    # within the assertion's remaining validity window.
    window = max(1, exp - now)
    if not replay_cache.consume(f"wag:{iss}\n{jti}", now=now, window=window):
        raise WagError("wag.replay", "assertion jti was already used")

    record: dict[str, Any] = {
        "schema": SCHEMA_VALIDATED,
        "typ": WAG_TYP,
        "alg": "ES256",
        "kid": kid,
        "issuer_key_thumbprint": key_thumbprint,
        "iss": iss,
        "sub": sub,
        "aud": audience,
        "jti": jti,
        "iat": iat,
        "exp": exp,
        "scopes": scopes,
        "display_nickname": nickname,
        "display_nickname_used_for_authorization": False,
        "assertion_sha256": hashlib.sha256(assertion.encode("ascii")).hexdigest(),
        "jti_single_use": True,
        "checked_at": now,
        "note": "draft-style WAG validation, not conformance; assertion is a bearer credential made single-use by the gate; nickname is display-only and never authorization input.",
    }
    record["record_digest"] = "sha256:" + sha256_canonical(record)
    return record
