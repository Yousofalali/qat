"""Minimal ES256 compact-JWS helpers, JWK parsing and RFC 7638 thumbprints."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any

from .errors import AuthorityError
from .jcs import canonical_bytes, loads_strict
from . import p256

MAX_JWS_LENGTH = 16384


class JoseError(AuthorityError):
    pass


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise JoseError("jose.b64", "base64url segment must be a non-empty string")
    if any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in value):
        raise JoseError("jose.b64", "base64url segment contains illegal characters")
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:  # pragma: no cover - defensive
        raise JoseError("jose.b64", "base64url decode failed") from exc
    if b64u_encode(raw) != value:
        raise JoseError("jose.b64", "non-canonical base64url encoding")
    return raw


def jwk_p256_thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 thumbprint for an EC P-256 public JWK."""
    required = {"crv": jwk.get("crv"), "kty": jwk.get("kty"), "x": jwk.get("x"), "y": jwk.get("y")}
    if required["crv"] != "P-256" or required["kty"] != "EC":
        raise JoseError("jose.jwk", "JWK must be EC P-256")
    if not isinstance(required["x"], str) or not isinstance(required["y"], str):
        raise JoseError("jose.jwk", "JWK x/y must be strings")
    return b64u_encode(hashlib.sha256(canonical_bytes(required)).digest())


def parse_p256_jwk(jwk: Any, *, allow_private: bool = False) -> tuple[int, int]:
    if not isinstance(jwk, dict):
        raise JoseError("jose.jwk", "JWK must be an object")
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise JoseError("jose.jwk", "only EC P-256 JWKs are accepted")
    if "d" in jwk and not allow_private:
        raise JoseError("jose.jwk", "private key material is not allowed in a public JWK")
    for member in ("x", "y"):
        if not isinstance(jwk.get(member), str):
            raise JoseError("jose.jwk", f"JWK missing string member {member}")
    try:
        x_raw = b64u_decode(jwk["x"])
        y_raw = b64u_decode(jwk["y"])
    except AuthorityError as exc:
        raise JoseError("jose.jwk", f"JWK coordinate is not canonical base64url: {exc.message}") from exc
    if len(x_raw) != 32 or len(y_raw) != 32:
        raise JoseError("jose.jwk", "P-256 coordinates must be 32 bytes")
    x = int.from_bytes(x_raw, "big")
    y = int.from_bytes(y_raw, "big")
    if not p256.is_on_curve(x, y):
        raise JoseError("jose.jwk", "JWK point is not on P-256")
    return x, y


def jwk_from_keypair(key: p256.KeyPair) -> dict[str, str]:
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": b64u_encode(key.x_bytes()),
        "y": b64u_encode(key.y_bytes()),
    }


def sign_es256(signing_input: bytes, key: p256.KeyPair) -> bytes:
    return p256.der_to_raw(p256.sign_sha256(signing_input, key.d))


def verify_es256(signing_input: bytes, signature: bytes, jwk: dict[str, Any]) -> bool:
    try:
        x, y = parse_p256_jwk(jwk)
        if len(signature) != 64:
            return False
        der = p256.raw_to_der(signature)
    except (AuthorityError, ValueError):
        return False
    return p256.verify_sha256(signing_input, (x, y), der)


def sign_jws(header: dict[str, Any], payload: dict[str, Any], key: p256.KeyPair) -> str:
    h = b64u_encode(canonical_bytes(header))
    p = b64u_encode(canonical_bytes(payload))
    signing_input = (h + "." + p).encode("ascii")
    sig = sign_es256(signing_input, key)
    return f"{h}.{p}.{b64u_encode(sig)}"


@dataclass
class JwsParts:
    token: str
    header: dict[str, Any]
    payload: dict[str, Any]
    header_segment: str
    payload_segment: str
    signing_input: bytes
    signature: bytes


def decode_jws(token: Any) -> JwsParts:
    if not isinstance(token, str) or len(token) > MAX_JWS_LENGTH:
        raise JoseError("jose.compact", "JWS must be a compact string within size limits")
    segments = token.split(".")
    if len(segments) != 3 or any(not segment for segment in segments):
        raise JoseError("jose.compact", "JWS must have three non-empty segments")
    header_raw = b64u_decode(segments[0])
    payload_raw = b64u_decode(segments[1])
    signature = b64u_decode(segments[2])
    try:
        header = loads_strict(header_raw)
        payload = loads_strict(payload_raw)
    except ValueError as exc:
        raise JoseError("jose.json", f"strict JSON parse failed: {exc}") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise JoseError("jose.json", "JWS header and payload must be JSON objects")
    if header.get("b64") is False:
        raise JoseError("jose.b64", "unencoded JWS payloads are not supported")
    if "crit" in header:
        raise JoseError("jose.crit", "critical header extensions are not supported")
    return JwsParts(
        token=token,
        header=header,
        payload=payload,
        header_segment=segments[0],
        payload_segment=segments[1],
        signing_input=(segments[0] + "." + segments[1]).encode("ascii"),
        signature=signature,
    )
