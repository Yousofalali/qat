#!/usr/bin/env python3
"""CLI for the QAT authority profiles: verify-dpop, verify-wag, verify-chain, selftest."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from qat_authority import p256
from qat_authority.delegation import (
    build_child_token,
    build_root_token,
    verify_delegation_chain,
)
from qat_authority.dpop_body import (
    DpopReplayCache,
    PROFILE as DPOP_PROFILE,
    body_sha256_b64u,
    jsonrpc_request_digest,
    verify_dpop_request,
)
from qat_authority.errors import AuthorityError
from qat_authority.jcs import loads_strict
from qat_authority.jose import b64u_encode, jwk_from_keypair, sign_jws
from qat_authority.wag import WAG_TYP, validate_wag_assertion


def _read_json(path: str) -> Any:
    return loads_strict(Path(path).read_bytes())


def _emit(payload: dict[str, Any], ok: bool) -> int:
    print(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True))
    return 0 if ok else 1


def _error(exc: AuthorityError) -> dict[str, Any]:
    return {"ok": False, "error": exc.code, "message": exc.message}


def cmd_verify_dpop(args: argparse.Namespace) -> int:
    proof = Path(args.proof).read_text(encoding="utf-8").strip()
    raw_body = Path(args.body).read_bytes() if args.body else args.body_string.encode("utf-8")
    access_token = Path(args.access_token_file).read_text(encoding="utf-8").strip() if args.access_token_file else None
    jsonrpc_request = None
    if args.jsonrpc:
        try:
            jsonrpc_request = loads_strict(raw_body)
        except Exception as exc:  # noqa: BLE001
            return _emit({"ok": False, "error": "dpop.jsonrpc", "message": f"body is not strict JSON: {exc}"}, False)
    try:
        record = verify_dpop_request(
            proof,
            method=args.method,
            url=args.url,
            raw_body=raw_body,
            now=args.now,
            replay_cache=DpopReplayCache(),
            access_token=access_token,
            require_access_token=args.require_access_token,
            expected_jkt=args.jkt,
            expected_nonce=args.nonce,
            jsonrpc_request=jsonrpc_request,
            max_skew=args.max_skew,
        )
    except AuthorityError as exc:
        return _emit(_error(exc), False)
    return _emit({"ok": True, **record}, True)


def cmd_verify_wag(args: argparse.Namespace) -> int:
    assertion = Path(args.assertion).read_text(encoding="utf-8").strip()
    jwks = _read_json(args.jwks)
    if not isinstance(jwks, dict):
        return _emit({"ok": False, "error": "wag.kid", "message": "jwks file must be a kid->JWK object"}, False)
    try:
        record = validate_wag_assertion(
            assertion,
            issuer_jwks=jwks,
            issuer=args.issuer,
            audience=args.audience,
            replay_cache=DpopReplayCache(),
            now=args.now,
        )
    except AuthorityError as exc:
        return _emit(_error(exc), False)
    return _emit({"ok": True, **record}, True)


def cmd_verify_chain(args: argparse.Namespace) -> int:
    tokens = _read_json(args.tokens)
    jwks = _read_json(args.jwks)
    try:
        record = verify_delegation_chain(
            tokens,
            root_jwks=jwks,
            now=args.now,
            requested_scope=args.requested_scope,
            audience=args.audience,
        )
    except AuthorityError as exc:
        return _emit(_error(exc), False)
    return _emit({"ok": True, **record}, True)


def cmd_selftest(args: argparse.Namespace) -> int:
    """Deterministically mint demo credentials and prove one positive + key negatives per profile."""
    now = args.now or int(time.time())

    def det(label: str) -> p256.KeyPair:
        scalar = int.from_bytes(hashlib.sha256(label.encode()).digest(), "big") % (p256.N - 1) + 1
        return p256.KeyPair.from_private_scalar(scalar)

    outcomes: list[dict[str, Any]] = []
    records: dict[str, Any] = {}

    # --- DPoP body-bound ---
    dpop_key = det("selftest-dpop")
    body = b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes.md"}}}'
    request = loads_strict(body)
    token = "selftest-access-token"
    url = "https://mcp.example/rpc"

    def proof(jti="selftest-jti-0001", **over):  # type: ignore[no-untyped-def]
        payload = {
            "qat_profile": DPOP_PROFILE,
            "jti": jti,
            "htm": "POST",
            "htu": url,
            "iat": now,
            "body_sha256": body_sha256_b64u(body),
            "ath": b64u_encode(hashlib.sha256(token.encode("ascii")).digest()),
            "jsonrpc_sha256": jsonrpc_request_digest(request),
        }
        payload.update(over)
        return sign_jws({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk_from_keypair(dpop_key)}, payload, dpop_key)

    cache = DpopReplayCache()
    records["dpop"] = verify_dpop_request(
        proof(), method="POST", url=url, raw_body=body, now=now, replay_cache=cache,
        access_token=token, jsonrpc_request=request,
    )
    outcomes.append({"profile": "dpop", "vector": "valid_request", "verdict": "accepted"})
    negatives = [
        ("body_substitution", proof("selftest-jti-0002"), dict(raw_body=body.replace(b"notes.md", b"secrets.md"))),
        ("wrong_token", proof("selftest-jti-0003"), dict(access_token="different-token")),
        ("wrong_target", proof("selftest-jti-0004", htu="https://mcp.example/other"), {}),
        ("wrong_method", proof("selftest-jti-0005", htm="GET"), {}),
        ("replay", proof(), {}),
    ]
    for name, pf, over in negatives:
        kwargs = dict(method="POST", url=url, raw_body=body, now=now, replay_cache=cache, access_token=token, jsonrpc_request=request)
        kwargs.update(over)
        try:
            verify_dpop_request(pf, **kwargs)
            outcomes.append({"profile": "dpop", "vector": name, "verdict": "ACCEPTED_UNEXPECTEDLY"})
        except AuthorityError as exc:
            outcomes.append({"profile": "dpop", "vector": name, "verdict": "rejected", "code": exc.code})

    # --- WAG-shaped assertion ---
    issuer_key = det("selftest-wag-issuer")
    issuer = "https://as.example.com"
    audience = "https://mcp.example.com/rpc"
    kid = "selftest-kid-1"
    wag_payload = {
        "iss": issuer, "sub": "agent:selftest", "aud": audience, "iat": now - 5, "exp": now + 300,
        "jti": "selftest-wag-jti-0001", "scope": "files:read tools:call", "nickname": "selftest-agent",
    }
    assertion = sign_jws({"alg": "ES256", "typ": WAG_TYP, "kid": kid}, wag_payload, issuer_key)
    wag_cache = DpopReplayCache()
    records["wag"] = validate_wag_assertion(
        assertion, issuer_jwks={kid: jwk_from_keypair(issuer_key)}, issuer=issuer, audience=audience,
        replay_cache=wag_cache, now=now,
    )
    outcomes.append({"profile": "wag", "vector": "valid_assertion", "verdict": "accepted"})
    for name, pf in (("replay", assertion),):
        try:
            validate_wag_assertion(pf, issuer_jwks={kid: jwk_from_keypair(issuer_key)}, issuer=issuer, audience=audience, replay_cache=wag_cache, now=now)
            outcomes.append({"profile": "wag", "vector": name, "verdict": "ACCEPTED_UNEXPECTEDLY"})
        except AuthorityError as exc:
            outcomes.append({"profile": "wag", "vector": name, "verdict": "rejected", "code": exc.code})

    # --- Delegation chain ---
    root_issuer, agent_a, agent_b = det("selftest-root-issuer"), det("selftest-agent-a"), det("selftest-agent-b")
    root_kid = "selftest-root-1"
    root = build_root_token(
        issuer_key=root_issuer, issuer_kid=root_kid, holder_key=agent_a, iss=issuer, sub="agent:a",
        aud=audience, iat=now - 30, exp=now + 3600, jti="selftest-root-jti-01", scope="files:read:* tools:call",
        del_max_depth=2, constraints={"max_amount": 100, "one_of_region": ["us", "eu"]},
    )
    child = build_child_token(
        parent_token=root, parent_holder_key=agent_a, child_holder_key=agent_b, iss="agent:a", sub="agent:b",
        aud=audience, iat=now - 10, exp=now + 600, jti="selftest-child1-jti-01", scope="files:read:docs/*",
        del_max_depth=1, constraints={"max_amount": 25, "one_of_region": ["eu"]},
    )
    root_jwks = {root_kid: jwk_from_keypair(root_issuer)}
    records["delegation"] = verify_delegation_chain(
        [root, child], root_jwks=root_jwks, now=now, requested_scope="files:read:docs/a.md", audience=audience,
    )
    outcomes.append({"profile": "delegation", "vector": "valid_chain", "verdict": "accepted"})
    widened = build_child_token(
        parent_token=root, parent_holder_key=agent_a, child_holder_key=agent_b, iss="agent:a", sub="agent:b",
        aud=audience, iat=now - 10, exp=now + 600, jti="selftest-child1-jti-02", scope="files:admin:all",
        del_max_depth=1, constraints={"max_amount": 25, "one_of_region": ["eu"]},
    )
    try:
        verify_delegation_chain([root, widened], root_jwks=root_jwks, now=now)
        outcomes.append({"profile": "delegation", "vector": "scope_widening", "verdict": "ACCEPTED_UNEXPECTEDLY"})
    except AuthorityError as exc:
        outcomes.append({"profile": "delegation", "vector": "scope_widening", "verdict": "rejected", "code": exc.code})

    report = {
        "schema": "qat-authority.selftest/1",
        "profiles": ["qat-dpop-body/v1", "qat-wag.validated/1", "qat-agent-delegation/1"],
        "now": now,
        "outcomes": outcomes,
        "unexpected_accepts": sum(1 for item in outcomes if item["verdict"] == "ACCEPTED_UNEXPECTEDLY"),
        "record_digests": {name: rec["record_digest"] for name, rec in records.items()},
        "records": records,
        "note": "Experimental QAT authority profiles; not MCP DPoP/WAG conformance and not a production authorization server.",
    }
    return _emit(report, report["unexpected_accepts"] == 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("selftest", help="mint demo credentials and run positive/negative vectors")
    p.add_argument("--now", type=int)
    p.set_defaults(func=cmd_selftest)

    p = sub.add_parser("verify-dpop", help="verify qat-dpop-body/v1 proof against a request")
    p.add_argument("--proof", required=True)
    p.add_argument("--method", default="POST")
    p.add_argument("--url", required=True)
    p.add_argument("--body")
    p.add_argument("--body-string", default="")
    p.add_argument("--access-token-file")
    p.add_argument("--require-access-token", action="store_true")
    p.add_argument("--jkt")
    p.add_argument("--nonce")
    p.add_argument("--jsonrpc", action="store_true", help="parse body as JSON-RPC and enforce jsonrpc_sha256")
    p.add_argument("--max-skew", type=int, default=300)
    p.add_argument("--now", type=int)
    p.set_defaults(func=cmd_verify_dpop)

    p = sub.add_parser("verify-wag", help="validate a WAG-shaped assertion against pinned issuer keys")
    p.add_argument("--assertion", required=True)
    p.add_argument("--jwks", required=True)
    p.add_argument("--issuer", required=True)
    p.add_argument("--audience", required=True)
    p.add_argument("--now", type=int)
    p.set_defaults(func=cmd_verify_wag)

    p = sub.add_parser("verify-chain", help="verify an attenuating delegation chain")
    p.add_argument("--tokens", required=True)
    p.add_argument("--jwks", required=True)
    p.add_argument("--now", type=int)
    p.add_argument("--audience")
    p.add_argument("--requested-scope")
    p.set_defaults(func=cmd_verify_chain)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
