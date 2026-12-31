"""`qat-dpop-body/v1`: a DPoP proof profile that also binds the exact request body.

RFC 9449 / the MCP DPoP profile bind `htm` + `htu` and the access token's
`ath`, but deliberately do not bind the request body. This QAT profile adds:

  * `qat_profile`: literal "qat-dpop-body/v1"
  * `body_sha256`: base64url(SHA-256(exact on-wire request body bytes))
  * optional `jsonrpc_sha256`: sha256("qat.mcp.jsonrpc/v1\\n" + JCS(parsed JSON-RPC request))

and the gate recomputes both against the bytes it is about to forward. A
captured proof + token replayed with a different body fails closed. This is a
QAT profile, not MCP DPoP conformance.
"""

from __future__ import annotations

import hashlib
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from .errors import AuthorityError, DpopError
from .jcs import canonical_bytes, sha256_canonical
from .jose import b64u_encode, decode_jws, jwk_p256_thumbprint, parse_p256_jwk, verify_es256

PROFILE = "qat-dpop-body/v1"
SCHEMA_VERIFIED = "qat-dpop-body.verified/1"
DPOP_TYP = "dpop+jwt"
JSONRPC_DOMAIN = b"qat.mcp.jsonrpc/v1"
MAX_BODY_BYTES = 16 * 1024 * 1024


class DpopReplayCache:
    """In-memory single-use `jti` store scoped to the proof acceptance window."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: dict[str, int] = {}

    def consume(self, jti: str, *, now: int, window: int | None = None, retain_until: int | None = None) -> bool:
        """Record jti. Return True the first time, False on a replay.

        `retain_until` is an absolute retention boundary (exclusive end): the
        entry is kept while `now < retain_until`. If only `window` is given,
        `retain_until = now + window + 1` so the entry survives the full
        inclusive window it was recorded for.
        """
        if retain_until is None:
            if window is None:
                raise ValueError("consume requires window or retain_until")
            retain_until = now + max(0, int(window)) + 1
        with self._lock:
            expired = [key for key, expiry in self._seen.items() if expiry <= now]
            for key in expired:
                del self._seen[key]
            if jti in self._seen:
                return False
            self._seen[jti] = int(retain_until)
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)


def body_sha256_b64u(raw_body: bytes) -> str:
    return b64u_encode(hashlib.sha256(raw_body).digest())


def jsonrpc_request_digest(request: Any) -> str:
    """sha256:<hex> over the domain-separated canonical JSON-RPC request."""
    return "sha256:" + hashlib.sha256(JSONRPC_DOMAIN + b"\n" + canonical_bytes(request)).hexdigest()


def normalize_htu(url: str) -> str:
    if not isinstance(url, str) or not url:
        raise DpopError("dpop.htu", "URL must be a non-empty string")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise DpopError("dpop.htu", "URL is malformed") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise DpopError("dpop.htu", "URL scheme must be http or https")
    if parts.username is not None or parts.password is not None:
        raise DpopError("dpop.htu", "URL must not carry userinfo")
    host = parts.hostname
    if not host:
        raise DpopError("dpop.htu", "URL must carry a host")
    default_port = 443 if scheme == "https" else 80
    host_text = f"[{host}]" if ":" in host else host
    netloc = host_text if port in (None, default_port) else f"{host_text}:{port}"
    path = parts.path or "/"
    return f"{scheme}://{netloc}{path}"


def _require_int(value: Any, code: str, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise DpopError(code, f"{name} must be an integer")
    return value


def verify_dpop_request(
    proof: Any,
    *,
    method: str,
    url: str,
    raw_body: bytes,
    now: int | None = None,
    replay_cache: DpopReplayCache,
    access_token: str | None = None,
    require_access_token: bool = False,
    expected_jkt: str | None = None,
    expected_nonce: str | None = None,
    jsonrpc_request: Any | None = None,
    max_skew: int = 300,
) -> dict[str, Any]:
    """Verify one DPoP proof against the exact request about to be dispatched.

    Raises DpopError(code, message) on any failure. Never consumes a jti unless
    every other check has already passed.
    """
    if now is None:
        now = int(time.time())
    if not isinstance(method, str) or not method:
        raise DpopError("dpop.htm", "HTTP method is required")
    if not isinstance(raw_body, (bytes, bytearray)):
        raise DpopError("dpop.body", "raw body must be bytes")
    raw_body = bytes(raw_body)
    if len(raw_body) > MAX_BODY_BYTES:
        raise DpopError("dpop.body", "request body exceeds profile size limit")
    if not isinstance(max_skew, int) or isinstance(max_skew, bool) or max_skew <= 0:
        raise DpopError("dpop.iat", "max_skew must be a positive integer")

    try:
        parts = decode_jws(proof)
    except AuthorityError as exc:
        raise DpopError("dpop.proof", f"malformed proof: {exc.message}") from exc
    header = parts.header
    if header.get("typ") != DPOP_TYP:
        raise DpopError("dpop.typ", "proof header typ must be dpop+jwt")
    if header.get("alg") != "ES256":
        raise DpopError("dpop.alg", "proof header alg must be ES256")
    if "jwk" not in header:
        raise DpopError("dpop.jwk", "proof header must carry a public jwk")
    if any(name in header for name in ("jku", "x5c", "x5u")):
        raise DpopError("dpop.jwk", "proof must not reference external key material")
    try:
        parse_p256_jwk(header["jwk"])
        jkt = jwk_p256_thumbprint(header["jwk"])
    except AuthorityError as exc:
        raise DpopError("dpop.jwk", exc.message) from exc
    if not verify_es256(parts.signing_input, parts.signature, header["jwk"]):
        raise DpopError("dpop.sig", "proof signature does not verify under the embedded jwk")

    payload = parts.payload
    if payload.get("qat_profile") != PROFILE:
        raise DpopError("dpop.profile", f"proof qat_profile must be {PROFILE}")
    jti = payload.get("jti")
    if not isinstance(jti, str) or not (8 <= len(jti) <= 200) or jti != jti.strip():
        raise DpopError("dpop.jti", "jti must be a trimmed string of 8..200 characters")

    htm = payload.get("htm")
    if not isinstance(htm, str) or htm != method.upper():
        raise DpopError("dpop.htm", "proof htm does not match the request method")
    htu = payload.get("htu")
    if not isinstance(htu, str) or "?" in htu or "#" in htu:
        raise DpopError("dpop.htu", "proof htu must be a URI without query or fragment")
    if normalize_htu(htu) != normalize_htu(url):
        raise DpopError("dpop.htu", "proof htu does not match the request target")

    iat = _require_int(payload.get("iat"), "dpop.iat", "iat")
    if iat is None or abs(now - iat) > max_skew:
        raise DpopError("dpop.iat", "proof iat is outside the acceptance window")

    expected_body = body_sha256_b64u(raw_body)
    if payload.get("body_sha256") != expected_body:
        raise DpopError("dpop.body", "proof body_sha256 does not match the exact request body bytes")

    if expected_nonce is not None:
        if payload.get("nonce") != expected_nonce:
            raise DpopError("dpop.nonce", "proof nonce does not match the server nonce")
    elif "nonce" in payload and not isinstance(payload.get("nonce"), str):
        raise DpopError("dpop.nonce", "nonce must be a string")

    ath_value: str | None = None
    if access_token is not None:
        if not isinstance(access_token, str) or not access_token or not access_token.isascii():
            raise DpopError("dpop.ath", "access token must be non-empty ASCII")
        expected_ath = b64u_encode(hashlib.sha256(access_token.encode("ascii")).digest())
        if payload.get("ath") != expected_ath:
            raise DpopError("dpop.ath", "proof ath does not match the presented access token")
        ath_value = expected_ath
    elif require_access_token:
        raise DpopError("dpop.ath", "a DPoP-bound access token is required")
    elif "ath" in payload and not isinstance(payload.get("ath"), str):
        raise DpopError("dpop.ath", "ath must be a string")

    if expected_jkt is not None and jkt != expected_jkt:
        raise DpopError("dpop.jkt", "proof key thumbprint does not match the token cnf.jkt")

    jsonrpc_digest: str | None = None
    if jsonrpc_request is not None:
        jsonrpc_digest = jsonrpc_request_digest(jsonrpc_request)
        if payload.get("jsonrpc_sha256") != jsonrpc_digest:
            raise DpopError("dpop.jsonrpc", "proof jsonrpc_sha256 does not match the parsed JSON-RPC request")
    elif "jsonrpc_sha256" in payload:
        raise DpopError("dpop.jsonrpc", "proof carries jsonrpc_sha256 but no parsed JSON-RPC request was supplied for recomputation")

    # A proof with iat ahead of the server clock stays acceptable until
    # now == iat + max_skew (inclusive). Retain the jti through that instant
    # (+1 so the exclusive purge boundary is after the last valid moment).
    if not replay_cache.consume(jti, now=now, retain_until=iat + max_skew + 1):
        raise DpopError("dpop.replay", "proof jti was already used within the acceptance window")

    record: dict[str, Any] = {
        "schema": SCHEMA_VERIFIED,
        "profile": PROFILE,
        "jkt": jkt,
        "jti": jti,
        "htm": htm,
        "htu": normalize_htu(htu),
        "iat": iat,
        "nonce": payload.get("nonce"),
        "ath": ath_value if ath_value is not None else payload.get("ath"),
        "body_sha256": expected_body,
        "body_sha256_hex": hashlib.sha256(raw_body).hexdigest(),
        "body_bytes": len(raw_body),
        "jsonrpc_sha256": jsonrpc_digest,
        "jsonrpc_sha256_claimed": payload.get("jsonrpc_sha256"),
        "proof_sha256": hashlib.sha256(proof.encode("ascii")).hexdigest(),
        "checked_at": now,
        "acceptance_window_seconds": max_skew,
        "replay_state": "jti_consumed_single_use",
        "note": "QAT profile: proof is bound to htm, htu, access token ath, exact body bytes and parsed JSON-RPC digest; not MCP DPoP conformance.",
    }
    record["record_digest"] = "sha256:" + sha256_canonical(record)
    return record
