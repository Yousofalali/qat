"""Attenuating delegation-chain verifier (QAT profile `qat-agent-delegation/1`).

Modeled on the attenuation math of
`draft-asor-wimse-agent-delegation-chain-01` (parent signing-input hash,
`del_depth` / `del_max_depth`, scope/constraint subsumption, expiry) but this
is a QAT profile, not wire conformance to that draft.

Chain shape: the root token is signed by a pinned issuer key (`root_jwks`).
Every child token is signed by the holder key named in its parent's `cnf.jwk`
(`iss` of a child equals `sub` of its parent), carries
`par_hash = b64u(SHA-256(ASCII(header_b64 + "." + payload_b64)))` of its parent,
and may only narrow scope, constraints, expiry, audience and depth.

What this does not do: mint authority, check online revocation, or stop a
parent token from remaining valid after it was attenuated.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any

from .errors import AuthorityError, DelegationError
from .jcs import canonical_json, sha256_canonical
from .jose import b64u_encode, decode_jws, jwk_from_keypair, jwk_p256_thumbprint, parse_p256_jwk, verify_es256
from . import p256

DELEGATION_TYP = "at+jwt"
PROFILE = "qat-agent-delegation/1"
SCHEMA_VERIFIED = "qat-agent-delegation.verified/1"
MAX_CHAIN = 16
CLOCK_SKEW = 60


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_scope(scope: Any) -> list[str]:
    if not isinstance(scope, str):
        raise DelegationError("delegation.scope", "scope must be a space-delimited string")
    tokens: list[str] = []
    for token in scope.split():
        if "*" in token:
            if token.count("*") != 1 or not token.endswith("*"):
                raise DelegationError("delegation.scope", f"malformed wildcard scope token: {token}")
            if len(token) > 1 and token[-2] not in ":/":
                raise DelegationError("delegation.scope", f"wildcard must be segment-bounded: {token}")
        if token in tokens:
            continue
        tokens.append(token)
    return sorted(tokens)


def scope_covers(parent_token: str, child_token: str) -> bool:
    if parent_token == "*":
        return True
    if parent_token.endswith("*"):
        prefix = parent_token[:-1]
        return child_token.startswith(prefix) and len(child_token) > len(prefix)
    return child_token == parent_token


def uncovered_scopes(parent_scopes: list[str], child_scopes: list[str]) -> list[str]:
    return [token for token in child_scopes if not any(scope_covers(p, token) for p in parent_scopes)]


def _parse_constraints(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise DelegationError("delegation.constraint", "constraints must be an object")
    parsed: dict[str, Any] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            raise DelegationError("delegation.constraint", "constraint names must be strings")
        if key == "rank" or key.startswith("max_") or key.startswith("min_"):
            if not _is_int(item):
                raise DelegationError("delegation.constraint", f"{key} must be an integer")
            parsed[key] = item
        elif key.startswith("one_of_"):
            if not isinstance(item, list) or not item:
                raise DelegationError("delegation.constraint", f"{key} must be a non-empty list")
            for element in item:
                if isinstance(element, (dict, list, float)) or element is None:
                    raise DelegationError("delegation.constraint", f"{key} accepts scalar values only")
            parsed[key] = list(item)
        else:
            raise DelegationError("delegation.constraint_unknown", f"constraint {key} is outside the closed vocabulary")
    return parsed


def check_constraints(parent: dict[str, Any], child: dict[str, Any]) -> None:
    """Ensure every parent constraint is present in the child and no looser."""
    for key, pv in parent.items():
        if key not in child:
            raise DelegationError("delegation.constraint_dropped", f"child dropped parent constraint {key}")
        cv = child[key]
        if key == "rank" or key.startswith("max_"):
            if not _is_int(cv) or cv > pv:
                raise DelegationError("delegation.constraint_widened", f"{key}: {cv!r} widens parent bound {pv!r}")
        elif key.startswith("min_"):
            if not _is_int(cv) or cv < pv:
                raise DelegationError("delegation.constraint_widened", f"{key}: {cv!r} widens parent bound {pv!r}")
        elif key.startswith("one_of_"):
            if not isinstance(cv, list):
                raise DelegationError("delegation.constraint_widened", f"{key}: child value is not a list")
            if not {canonical_json(v) for v in cv} <= {canonical_json(v) for v in pv}:
                raise DelegationError("delegation.constraint_widened", f"{key}: child values are not a subset of parent")


def _required_str(payload: dict[str, Any], name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value:
        raise DelegationError("delegation.claims", f"{name} must be a non-empty string")
    return value


def verify_delegation_chain(
    tokens: Any,
    *,
    root_jwks: dict[str, dict[str, Any]],
    now: int | None = None,
    requested_scope: list[str] | str | None = None,
    audience: str | None = None,
) -> dict[str, Any]:
    """Verify a root→leaf chain and optionally evaluate a requested scope at the leaf."""
    if now is None:
        now = int(time.time())
    if not isinstance(tokens, list) or not tokens:
        raise DelegationError("delegation.empty", "tokens must be a non-empty list")
    if len(tokens) > MAX_CHAIN:
        raise DelegationError("delegation.depth_limit", f"chain exceeds {MAX_CHAIN} tokens")
    if not isinstance(root_jwks, dict) or not root_jwks:
        raise DelegationError("delegation.kid", "root_jwks must be a non-empty kid->JWK mapping")

    parent: dict[str, Any] | None = None
    seen_jti: set[str] = set()
    chain_hashes: list[str] = []
    root_summary: dict[str, Any] | None = None
    leaf_summary: dict[str, Any] | None = None
    leaf_scope: list[str] = []
    leaf_constraints: dict[str, Any] = {}
    leaf_exp = 0
    leaf_aud = ""

    for index, token in enumerate(tokens):
        try:
            parts = decode_jws(token)
        except AuthorityError as exc:
            raise DelegationError("delegation.token", f"link {index}: {exc.message}") from exc
        header, payload = parts.header, parts.payload
        if header.get("typ") != DELEGATION_TYP:
            raise DelegationError("delegation.typ", f"link {index}: typ must be at+jwt")
        if header.get("alg") != "ES256":
            raise DelegationError("delegation.alg", f"link {index}: alg must be ES256")
        if any(name in header for name in ("jwk", "jku", "x5c", "x5u")):
            raise DelegationError("delegation.key_source", f"link {index}: token must not carry or reference key material")

        if index == 0:
            kid = header.get("kid")
            if not isinstance(kid, str) or kid not in root_jwks:
                raise DelegationError("delegation.kid", "root token kid is not a pinned issuer key")
            pinned = root_jwks[kid]
            if not verify_es256(parts.signing_input, parts.signature, pinned):
                raise DelegationError("delegation.sig", "root token signature does not verify under the pinned key")
            try:
                root_jkt = jwk_p256_thumbprint(pinned)
            except AuthorityError as exc:
                raise DelegationError("delegation.kid", exc.message) from exc
        else:
            assert parent is not None
            if not verify_es256(parts.signing_input, parts.signature, parent["holder_jwk"]):
                raise DelegationError("delegation.sig", f"link {index}: signature does not verify under parent holder key")

        iss = _required_str(payload, "iss")
        sub = _required_str(payload, "sub")
        aud = _required_str(payload, "aud")
        jti = _required_str(payload, "jti")
        if jti in seen_jti:
            raise DelegationError("delegation.jti", f"link {index}: duplicate jti in chain")
        seen_jti.add(jti)

        iat = payload.get("iat")
        exp = payload.get("exp")
        if not _is_int(iat) or not _is_int(exp):
            raise DelegationError("delegation.claims", f"link {index}: iat and exp must be integers")
        if exp <= iat:
            raise DelegationError("delegation.exp", f"link {index}: exp must be after iat")
        if now >= exp:
            raise DelegationError("delegation.exp", f"link {index}: token is expired")
        if iat > now + CLOCK_SKEW:
            raise DelegationError("delegation.iat", f"link {index}: iat is too far in the future")

        depth = payload.get("del_depth")
        max_depth = payload.get("del_max_depth")
        if not _is_int(depth) or not _is_int(max_depth):
            raise DelegationError("delegation.claims", f"link {index}: del_depth/del_max_depth must be integers")
        if max_depth < 0 or max_depth > MAX_CHAIN or depth < 0:
            raise DelegationError("delegation.depth_limit", f"link {index}: depth outside 0..{MAX_CHAIN}")
        if depth > max_depth:
            raise DelegationError("delegation.depth", f"link {index}: del_depth exceeds del_max_depth")

        cnf = payload.get("cnf")
        if not isinstance(cnf, dict) or not isinstance(cnf.get("jwk"), dict):
            raise DelegationError("delegation.cnf", f"link {index}: cnf.jwk holder key is required")
        try:
            x, y = parse_p256_jwk(cnf["jwk"])
            holder_jwk = {
                "kty": "EC",
                "crv": "P-256",
                "x": b64u_encode(x.to_bytes(32, "big")),
                "y": b64u_encode(y.to_bytes(32, "big")),
            }
            holder_jkt = jwk_p256_thumbprint(holder_jwk)
        except AuthorityError as exc:
            raise DelegationError("delegation.cnf", f"link {index}: {exc.message}") from exc

        constraints = _parse_constraints(payload.get("constraints"))
        scope = parse_scope(payload.get("scope"))

        if index == 0:
            if payload.get("par_hash") is not None:
                raise DelegationError("delegation.par_hash", "root token must not carry par_hash")
            if depth != 0:
                raise DelegationError("delegation.depth", "root token del_depth must be 0")
            root_summary = {
                "kid": kid,
                "key_thumbprint": root_jkt,
                "iss": iss,
                "sub": sub,
                "jti": jti,
                "token_sha256": hashlib.sha256(token.encode("ascii")).hexdigest(),
            }
        else:
            assert parent is not None
            expected_par = b64u_encode(hashlib.sha256(parent["signing_input"]).digest())
            if payload.get("par_hash") != expected_par:
                raise DelegationError("delegation.par_hash", f"link {index}: par_hash does not match the parent signing input")
            if iss != parent["claims"]["sub"]:
                raise DelegationError("delegation.issuer", f"link {index}: child iss must equal parent sub")
            if depth != parent["depth"] + 1:
                raise DelegationError("delegation.depth", f"link {index}: del_depth must increment by exactly 1")
            if max_depth > parent["max_depth"]:
                raise DelegationError("delegation.depth_limit", f"link {index}: del_max_depth may not increase")
            if exp > parent["exp"]:
                raise DelegationError("delegation.exp", f"link {index}: child exp exceeds parent exp")
            if iat < parent["iat"]:
                raise DelegationError("delegation.iat", f"link {index}: child iat predates parent iat")
            if aud != parent["claims"]["aud"]:
                raise DelegationError("delegation.audience", f"link {index}: child audience differs from parent")
            check_constraints(parent["constraints"], constraints)
            uncovered = uncovered_scopes(parent["scope"], scope)
            if uncovered:
                raise DelegationError("delegation.scope_widened", f"link {index}: child scope not covered by parent: {', '.join(uncovered)}")

        chain_hashes.append(hashlib.sha256(token.encode("ascii")).hexdigest())
        leaf_summary = {
            "iss": iss,
            "sub": sub,
            "aud": aud,
            "jti": jti,
            "iat": iat,
            "exp": exp,
            "del_depth": depth,
            "del_max_depth": max_depth,
            "token_sha256": chain_hashes[-1],
            "holder_key_thumbprint": holder_jkt,
        }
        leaf_scope = scope
        leaf_constraints = constraints
        leaf_exp = exp
        leaf_aud = aud
        parent = {
            "signing_input": parts.signing_input,
            "holder_jwk": holder_jwk,
            "claims": {"iss": iss, "sub": sub, "aud": aud, "jti": jti},
            "depth": depth,
            "max_depth": max_depth,
            "exp": exp,
            "iat": iat,
            "scope": scope,
            "constraints": constraints,
        }

    assert root_summary is not None and leaf_summary is not None and parent is not None
    if audience is not None and leaf_aud != audience:
        raise DelegationError("delegation.audience", "leaf audience does not match the expected resource")

    requested_eval: dict[str, Any] | None = None
    if requested_scope is not None:
        if isinstance(requested_scope, str):
            requested = parse_scope(requested_scope)
        elif isinstance(requested_scope, list) and all(isinstance(item, str) for item in requested_scope):
            requested = parse_scope(" ".join(requested_scope))
        else:
            raise DelegationError("delegation.scope", "requested_scope must be a string or list of strings")
        missing = uncovered_scopes(leaf_scope, requested)
        if missing:
            raise DelegationError("delegation.requested_scope", f"requested scope is not in the leaf grant: {', '.join(missing)}")
        requested_eval = {"requested": requested, "allowed": True}

    effective_digest = "sha256:" + sha256_canonical({"scope": leaf_scope, "constraints": leaf_constraints})
    record: dict[str, Any] = {
        "schema": SCHEMA_VERIFIED,
        "profile": PROFILE,
        "depth": leaf_summary["del_depth"],
        "max_depth": leaf_summary["del_max_depth"],
        "root": root_summary,
        "leaf": leaf_summary,
        "chain_token_sha256": chain_hashes,
        "effective_scope": leaf_scope,
        "effective_constraints": leaf_constraints,
        "effective_scope_digest": effective_digest,
        "expires_at": leaf_exp,
        "evaluated_scope": requested_eval,
        "checked_at": now,
        "note": "QAT attenuation profile modeled on draft-asor-wimse-agent-delegation-chain-01; not wire conformance; parent remains valid after attenuation; no online revocation check.",
    }
    record["record_digest"] = "sha256:" + sha256_canonical(record)
    return record


def build_root_token(
    *,
    issuer_key: p256.KeyPair,
    issuer_kid: str,
    holder_key: p256.KeyPair,
    iss: str,
    sub: str,
    aud: str,
    iat: int,
    exp: int,
    jti: str,
    scope: str,
    del_max_depth: int,
    constraints: dict[str, Any] | None = None,
) -> str:
    """Test/demo helper: mint a root delegation token."""
    from .jose import sign_jws

    payload: dict[str, Any] = {
        "iss": iss,
        "sub": sub,
        "aud": aud,
        "iat": iat,
        "exp": exp,
        "jti": jti,
        "scope": scope,
        "del_depth": 0,
        "del_max_depth": del_max_depth,
        "cnf": {"jwk": jwk_from_keypair(holder_key)},
    }
    if constraints:
        payload["constraints"] = constraints
    return sign_jws({"alg": "ES256", "typ": DELEGATION_TYP, "kid": issuer_kid}, payload, issuer_key)


def build_child_token(
    *,
    parent_token: str,
    parent_holder_key: p256.KeyPair,
    child_holder_key: p256.KeyPair,
    iss: str,
    sub: str,
    aud: str,
    iat: int,
    exp: int,
    jti: str,
    scope: str,
    del_max_depth: int,
    constraints: dict[str, Any] | None = None,
) -> str:
    """Test/demo helper: mint a child token linked to parent_token."""
    from .jose import sign_jws

    parent_parts = decode_jws(parent_token)
    parent_depth = parent_parts.payload.get("del_depth", 0)
    par_hash = b64u_encode(hashlib.sha256(parent_parts.signing_input).digest())
    payload: dict[str, Any] = {
        "iss": iss,
        "sub": sub,
        "aud": aud,
        "iat": iat,
        "exp": exp,
        "jti": jti,
        "scope": scope,
        "del_depth": parent_depth + 1,
        "del_max_depth": del_max_depth,
        "par_hash": par_hash,
        "cnf": {"jwk": jwk_from_keypair(child_holder_key)},
    }
    if constraints:
        payload["constraints"] = constraints
    return sign_jws({"alg": "ES256", "typ": DELEGATION_TYP}, payload, parent_holder_key)
