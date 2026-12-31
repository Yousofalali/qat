"""Executable positive/negative vectors for the QAT authority profiles."""

from __future__ import annotations

import base64
import copy
import hashlib
import secrets
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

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
from qat_authority.errors import AuthorityError, DelegationError, DpopError, WagError
from qat_authority.jcs import StrictJSONError, canonical_json, loads_strict
from qat_authority.jose import b64u_decode, b64u_encode, decode_jws, jwk_from_keypair, sign_jws
from qat_authority.wag import (
    WAG_TYP,
    validate_wag_assertion,
)

NOW = 1_800_000_000


def det_key(label: str) -> p256.KeyPair:
    scalar = int.from_bytes(hashlib.sha256(label.encode()).digest(), "big") % (p256.N - 1) + 1
    return p256.KeyPair.from_private_scalar(scalar)


KEY = det_key("qat-authority-dpop-key")
OTHER = det_key("qat-authority-other-key")
ISSUER_KEY = det_key("qat-authority-wag-issuer")
ROGUE = det_key("qat-authority-rogue")
DPOP_BODY = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a.txt"}}}'
DPOP_REQUEST = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {"name": "read_file", "arguments": {"path": "a.txt"}},
}
DPOP_URL = "https://mcp.example/rpc"
ACCESS_TOKEN = "qat-access-token-abc123"


def make_dpop(
    key: p256.KeyPair = KEY,
    *,
    jti: str = "dpop-jti-00000001",
    htm: str = "POST",
    htu: str = DPOP_URL,
    iat: int = NOW,
    body: bytes = DPOP_BODY,
    access_token: str | None = ACCESS_TOKEN,
    nonce: str | None = None,
    jsonrpc_request=DPOP_REQUEST,
    header_overrides: dict | None = None,
    payload_overrides: dict | None = None,
    remove: tuple[str, ...] = (),
) -> str:
    header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk_from_keypair(key)}
    payload: dict = {
        "qat_profile": DPOP_PROFILE,
        "jti": jti,
        "htm": htm,
        "htu": htu,
        "iat": iat,
        "body_sha256": body_sha256_b64u(body),
    }
    if access_token is not None:
        payload["ath"] = b64u_encode(hashlib.sha256(access_token.encode("ascii")).digest())
    if nonce is not None:
        payload["nonce"] = nonce
    if jsonrpc_request is not None:
        payload["jsonrpc_sha256"] = jsonrpc_request_digest(jsonrpc_request)
    if header_overrides:
        header.update(header_overrides)
    if payload_overrides:
        payload.update(payload_overrides)
    for name in remove:
        payload.pop(name, None)
        header.pop(name, None)
    return sign_jws(header, payload, key)


def flip_signature(token: str) -> str:
    h, p, s = token.split(".")
    raw = bytearray(b64u_decode(s))
    raw[len(raw) // 2] ^= 0x01
    return h + "." + p + "." + b64u_encode(bytes(raw))


class DpopBodyTests(unittest.TestCase):
    def setUp(self):
        self.cache = DpopReplayCache()

    def verify(self, proof, **overrides):
        kwargs = dict(
            method="POST",
            url=DPOP_URL,
            raw_body=DPOP_BODY,
            now=NOW,
            replay_cache=self.cache,
            access_token=ACCESS_TOKEN,
            jsonrpc_request=DPOP_REQUEST,
        )
        kwargs.update(overrides)
        return verify_dpop_request(proof, **kwargs)

    def assertCode(self, code, proof=None, **overrides):
        if proof is None:
            proof = make_dpop()
        with self.assertRaises(DpopError) as ctx:
            self.verify(proof, **overrides)
        self.assertEqual(ctx.exception.code, code, msg=str(ctx.exception))

    def test_happy_path_binds_method_url_token_body_and_jsonrpc(self):
        proof = make_dpop(nonce="server-nonce-1")
        record = self.verify(proof, expected_nonce="server-nonce-1")
        self.assertEqual(record["schema"], "qat-dpop-body.verified/1")
        self.assertEqual(record["profile"], "qat-dpop-body/v1")
        self.assertEqual(record["htm"], "POST")
        self.assertEqual(record["htu"], DPOP_URL)
        self.assertEqual(record["body_sha256"], body_sha256_b64u(DPOP_BODY))
        self.assertEqual(record["body_bytes"], len(DPOP_BODY))
        self.assertEqual(record["jsonrpc_sha256"], jsonrpc_request_digest(DPOP_REQUEST))
        self.assertEqual(record["nonce"], "server-nonce-1")
        self.assertEqual(record["replay_state"], "jti_consumed_single_use")
        self.assertTrue(record["record_digest"].startswith("sha256:"))
        self.assertEqual(len(record["jkt"]), 43)
        self.assertEqual(record["proof_sha256"], hashlib.sha256(proof.encode()).hexdigest())

    def test_body_substitution_with_same_proof_and_token_is_rejected(self):
        proof = make_dpop()
        altered = DPOP_BODY.replace(b"a.txt", b"b.txt")
        self.assertCode("dpop.body", proof, raw_body=altered)

    def test_jsonrpc_argument_substitution_is_rejected(self):
        proof = make_dpop()
        other_request = copy.deepcopy(DPOP_REQUEST)
        other_request["params"]["arguments"]["path"] = "b.txt"
        self.assertCode("dpop.jsonrpc", proof, jsonrpc_request=other_request)

    def test_jsonrpc_claim_requires_supplied_request_for_recomputation(self):
        proof = make_dpop()
        self.assertCode("dpop.jsonrpc", proof, jsonrpc_request=None)

    def test_jsonrpc_request_supplied_without_claim_is_rejected(self):
        proof = make_dpop(jsonrpc_request=None)
        self.assertCode("dpop.jsonrpc", proof)

    def test_wrong_method_is_rejected(self):
        self.assertCode("dpop.htm", make_dpop(htm="GET"))

    def test_wrong_target_is_rejected(self):
        self.assertCode("dpop.htu", make_dpop(htu="https://mcp.example/other"))
        self.assertCode("dpop.htu", make_dpop(htu="https://evil.example/rpc"))

    def test_htu_with_query_or_fragment_is_rejected(self):
        self.assertCode("dpop.htu", make_dpop(htu=DPOP_URL + "?x=1"))
        self.assertCode("dpop.htu", make_dpop(htu=DPOP_URL + "#frag"))

    def test_htu_normalization_default_port_and_host_case(self):
        proof = make_dpop(htu="HTTPS://MCP.Example:443/rpc")
        record = self.verify(proof)
        self.assertEqual(record["htu"], DPOP_URL)

    def test_wrong_access_token_is_rejected(self):
        self.assertCode("dpop.ath", make_dpop(), access_token="other-access-token")

    def test_missing_ath_is_rejected_when_token_presented(self):
        self.assertCode("dpop.ath", make_dpop(access_token=None))

    def test_required_access_token_missing_is_rejected(self):
        proof = make_dpop(access_token=None)
        self.assertCode("dpop.ath", proof, access_token=None, require_access_token=True)

    def test_stale_and_future_iat_are_rejected(self):
        self.assertCode("dpop.iat", make_dpop(iat=NOW - 301))
        self.assertCode("dpop.iat", make_dpop(iat=NOW + 301))
        # boundary values inside the window pass
        self.verify(make_dpop(iat=NOW - 300, jti="dpop-jti-boundary-1"))
        self.verify(make_dpop(iat=NOW + 300, jti="dpop-jti-boundary-2"))

    def test_wrong_typ_and_unsupported_alg_are_rejected(self):
        self.assertCode("dpop.typ", make_dpop(header_overrides={"typ": "jwt"}))
        self.assertCode("dpop.alg", make_dpop(header_overrides={"alg": "none"}))
        self.assertCode("dpop.alg", make_dpop(header_overrides={"alg": "HS256"}))

    def test_private_key_material_in_header_jwk_is_rejected(self):
        bad = jwk_from_keypair(KEY)
        bad["d"] = b64u_encode(KEY.d.to_bytes(32, "big"))
        self.assertCode("dpop.jwk", make_dpop(header_overrides={"jwk": bad}))

    def test_jwk_point_not_on_curve_is_rejected(self):
        bad = jwk_from_keypair(KEY)
        raw = bytearray(b64u_decode(bad["x"]))
        raw[0] ^= 0x01
        bad["x"] = b64u_encode(bytes(raw))
        self.assertCode("dpop.jwk", make_dpop(header_overrides={"jwk": bad}))

    def test_tampered_signature_is_rejected(self):
        self.assertCode("dpop.sig", flip_signature(make_dpop()))

    def test_proof_signed_by_other_key_under_victim_jwk_is_rejected(self):
        header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk_from_keypair(KEY)}
        payload = decode_jws(make_dpop()).payload
        proof = sign_jws(header, payload, OTHER)
        self.assertCode("dpop.sig", proof)

    def test_jkt_pin_mismatch_is_rejected(self):
        from qat_authority.jose import jwk_p256_thumbprint

        self.assertCode("dpop.jkt", make_dpop(), expected_jkt=jwk_p256_thumbprint(jwk_from_keypair(OTHER)))

    def test_nonce_mismatch_is_rejected(self):
        self.assertCode("dpop.nonce", make_dpop(nonce="nonce-a"), expected_nonce="nonce-b")
        self.assertCode("dpop.nonce", make_dpop(nonce=None), expected_nonce="nonce-b")

    def test_missing_profile_claim_is_rejected(self):
        self.assertCode("dpop.profile", make_dpop(remove=("qat_profile",)))
        self.assertCode("dpop.profile", make_dpop(payload_overrides={"qat_profile": "qat-dpop-body/v2"}))

    def test_jti_replay_is_rejected_single_use(self):
        proof = make_dpop()
        self.verify(proof)
        with self.assertRaises(DpopError) as ctx:
            self.verify(proof)
        self.assertEqual(ctx.exception.code, "dpop.replay")
        # same jti re-signed with a new signature is still the same jti
        again = make_dpop(jti="dpop-jti-00000001")
        with self.assertRaises(DpopError) as ctx:
            self.verify(again)
        self.assertEqual(ctx.exception.code, "dpop.replay")
        # a new jti passes
        self.verify(make_dpop(jti="dpop-jti-00000002"))

    def test_rejected_proof_does_not_consume_jti(self):
        proof = make_dpop()
        with self.assertRaises(DpopError):
            self.verify(proof, raw_body=DPOP_BODY + b" ")
        record = self.verify(proof)
        self.assertEqual(record["jti"], "dpop-jti-00000001")

    def test_future_iat_jti_is_retained_for_the_whole_validity_window(self):
        # Proof issued 300s ahead of the server clock is valid at NOW and stays
        # valid (same iat, |now-iat| <= 300) through NOW+600. The replay entry
        # must not expire early just because first use was before iat.
        proof = make_dpop(iat=NOW + 300, jti="dpop-jti-future-0001")
        self.verify(proof)
        for later in (NOW + 1, NOW + 300, NOW + 600):
            with self.assertRaises(DpopError) as ctx:
                self.verify(proof, now=later)
            self.assertEqual(ctx.exception.code, "dpop.replay", f"at now={later}: {ctx.exception}")
        # One second past the inclusive window the iat check itself rejects it.
        with self.assertRaises(DpopError) as ctx:
            self.verify(proof, now=NOW + 601)
        self.assertEqual(ctx.exception.code, "dpop.iat")

    def test_malformed_proof_is_rejected(self):
        self.assertCode("dpop.proof", "not-a-jws")
        self.assertCode("dpop.proof", "a.b")


class JcsTests(unittest.TestCase):
    def test_canonical_json_sorts_keys_and_has_no_whitespace(self):
        self.assertEqual(canonical_json({"b": 1, "a": [True, None, "x"]}), '{"a":[true,null,"x"],"b":1}')

    def test_keys_sort_by_utf16_code_units(self):
        # U+1F600 is surrogates D83D DE00 in UTF-16 => sorts before U+FFFF,
        # whereas UTF-8 byte order would place it after.
        value = {"\uffff": 1, "\U0001f600": 2}
        out = canonical_json(value)
        self.assertLess(out.index("\U0001f600"), out.index("\uffff"))

    def test_floats_are_rejected(self):
        with self.assertRaises(StrictJSONError):
            canonical_json({"timeout": 30.0})
        with self.assertRaises(StrictJSONError):
            loads_strict('{"timeout": 30.0}')
        with self.assertRaises(StrictJSONError):
            loads_strict('{"timeout": 1e3}')

    def test_duplicate_keys_and_nan_are_rejected_on_parse(self):
        with self.assertRaises(StrictJSONError):
            loads_strict('{"a": 1, "a": 2}')
        with self.assertRaises(StrictJSONError):
            loads_strict('{"a": NaN}')

    def test_lone_surrogate_is_rejected(self):
        with self.assertRaises(StrictJSONError):
            canonical_json("\ud800")


ISS = "https://as.example.com"
AUD = "https://mcp.example.com/rpc"
WAG_KID = "wag-2026-01"


def make_wag(
    key: p256.KeyPair = ISSUER_KEY,
    *,
    kid: str = WAG_KID,
    header_overrides: dict | None = None,
    payload_overrides: dict | None = None,
    remove: tuple[str, ...] = (),
) -> str:
    header = {"alg": "ES256", "typ": WAG_TYP, "kid": kid}
    payload = {
        "iss": ISS,
        "sub": "agent:planner-7",
        "aud": AUD,
        "iat": NOW - 5,
        "exp": NOW + 300,
        "jti": "wag-jti-00000001",
        "scope": "files:read docs:write",
        "nickname": "planner",
    }
    if header_overrides:
        header.update(header_overrides)
    if payload_overrides:
        payload.update(payload_overrides)
    for name in remove:
        payload.pop(name, None)
        header.pop(name, None)
    return sign_jws(header, payload, key)


class WagTests(unittest.TestCase):
    def setUp(self):
        self.cache = DpopReplayCache()
        self.jwks = {WAG_KID: jwk_from_keypair(ISSUER_KEY)}

    def validate(self, assertion, **overrides):
        kwargs = dict(issuer_jwks=self.jwks, issuer=ISS, audience=AUD, replay_cache=self.cache, now=NOW)
        kwargs.update(overrides)
        return validate_wag_assertion(assertion, **kwargs)

    def assertCode(self, code, assertion, **overrides):
        with self.assertRaises(WagError) as ctx:
            self.validate(assertion, **overrides)
        self.assertEqual(ctx.exception.code, code, msg=str(ctx.exception))

    def test_valid_assertion_is_validated_with_single_use_jti(self):
        record = self.validate(make_wag())
        self.assertEqual(record["schema"], "qat-wag.validated/1")
        self.assertEqual(record["sub"], "agent:planner-7")
        self.assertEqual(record["scopes"], ["docs:write", "files:read"])
        self.assertEqual(record["display_nickname"], "planner")
        self.assertFalse(record["display_nickname_used_for_authorization"])
        self.assertTrue(record["jti_single_use"])
        with self.assertRaises(WagError) as ctx:
            self.validate(make_wag())
        self.assertEqual(ctx.exception.code, "wag.replay")

    def test_nickname_is_display_only_and_never_grants_scope(self):
        record = self.validate(make_wag(payload_overrides={"nickname": "admin", "scope": "files:read"}))
        self.assertEqual(record["scopes"], ["files:read"])
        self.assertEqual(record["display_nickname"], "admin")
        self.assertNotIn("admin", record["scopes"])
        self.assertFalse(record["display_nickname_used_for_authorization"])

    def test_audience_list_is_accepted(self):
        record = self.validate(make_wag(payload_overrides={"aud": ["https://other.example", AUD]}))
        self.assertEqual(record["aud"], AUD)

    def test_wrong_typ_alg_or_embedded_key_is_rejected(self):
        self.assertCode("wag.typ", make_wag(header_overrides={"typ": "JWT"}))
        self.assertCode("wag.alg", make_wag(header_overrides={"alg": "none"}))
        self.assertCode("wag.alg", make_wag(header_overrides={"alg": "HS256"}))
        self.assertCode("wag.key_source", make_wag(header_overrides={"jwk": jwk_from_keypair(ISSUER_KEY)}))
        self.assertCode("wag.key_source", make_wag(header_overrides={"jku": "https://evil.example/jwks"}))

    def test_unknown_kid_and_wrong_key_are_rejected(self):
        self.assertCode("wag.kid", make_wag(kid="not-pinned"))
        self.assertCode("wag.sig", make_wag(key=ROGUE))
        self.assertCode("wag.sig", flip_signature(make_wag()))

    def test_issuer_must_match_pin_and_be_https_without_query(self):
        self.assertCode("wag.iss", make_wag(payload_overrides={"iss": "https://other-as.example.com"}))
        self.assertCode("wag.iss", make_wag(payload_overrides={"iss": "http://as.example.com"}))
        self.assertCode("wag.iss", make_wag(payload_overrides={"iss": ISS + "?x=1"}))

    def test_wrong_audience_is_rejected(self):
        self.assertCode("wag.aud", make_wag(payload_overrides={"aud": "https://other.example/rpc"}))
        self.assertCode("wag.aud", make_wag(payload_overrides={"aud": ["https://other.example"]}))

    def test_expired_future_and_overlong_lifetime_are_rejected(self):
        self.assertCode("wag.exp", make_wag(payload_overrides={"exp": NOW}))
        self.assertCode("wag.iat", make_wag(payload_overrides={"iat": NOW + 61}))
        self.assertCode("wag.lifetime", make_wag(payload_overrides={"exp": NOW + 2000}))
        self.assertCode("wag.exp", make_wag(payload_overrides={"iat": "now"}))

    def test_duplicate_json_members_are_rejected(self):
        header_seg = b64u_encode(canonical_json({"alg": "ES256", "typ": WAG_TYP, "kid": WAG_KID}).encode())
        payload_raw = b'{"iss":"https://as.example.com","scope":"a","scope":"b","exp":1,"iat":1,"jti":"wag-jti-00000001","sub":"x","aud":"y"}'
        token = header_seg + "." + b64u_encode(payload_raw) + "." + b64u_encode(b"\x00" * 64)
        self.assertCode("wag.assertion", token)


ROOT_ISSUER = det_key("qat-authority-root-issuer")
AGENT_A = det_key("qat-authority-agent-a")
AGENT_B = det_key("qat-authority-agent-b")
AGENT_C = det_key("qat-authority-agent-c")
ROOT_KID = "as-root-1"
CHAIN_ISS = "https://as.example.com"
CHAIN_AUD = "https://mcp.example.com/rpc"
ROOT_CONSTRAINTS = {"max_amount": 100, "min_confidence": 5, "one_of_region": ["us", "eu"], "rank": 2}
CHILD1_CONSTRAINTS = {"max_amount": 50, "min_confidence": 7, "one_of_region": ["eu"], "rank": 1}
CHILD2_CONSTRAINTS = {"max_amount": 25, "min_confidence": 8, "one_of_region": ["eu"], "rank": 0}


def root_token(**overrides) -> str:
    params = dict(
        issuer_key=ROOT_ISSUER,
        issuer_kid=ROOT_KID,
        holder_key=AGENT_A,
        iss=CHAIN_ISS,
        sub="agent:a",
        aud=CHAIN_AUD,
        iat=NOW - 30,
        exp=NOW + 3600,
        jti="root-jti-00000001",
        scope="files:read:* files:write:reports/* tools:call",
        del_max_depth=3,
        constraints=ROOT_CONSTRAINTS,
    )
    params.update(overrides)
    return build_root_token(**params)


def child1_token(parent: str | None = None, **overrides) -> str:
    params = dict(
        parent_token=parent if parent is not None else root_token(),
        parent_holder_key=AGENT_A,
        child_holder_key=AGENT_B,
        iss="agent:a",
        sub="agent:b",
        aud=CHAIN_AUD,
        iat=NOW - 20,
        exp=NOW + 1800,
        jti="child1-jti-0000001",
        scope="files:read:docs/* files:write:reports/q4/*",
        del_max_depth=2,
        constraints=CHILD1_CONSTRAINTS,
    )
    params.update(overrides)
    return build_child_token(**params)


def child2_token(parent: str, **overrides) -> str:
    params = dict(
        parent_token=parent,
        parent_holder_key=AGENT_B,
        child_holder_key=AGENT_C,
        iss="agent:b",
        sub="agent:c",
        aud=CHAIN_AUD,
        iat=NOW - 10,
        exp=NOW + 600,
        jti="child2-jti-0000001",
        scope="files:read:docs/q4.txt",
        del_max_depth=2,
        constraints=CHILD2_CONSTRAINTS,
    )
    params.update(overrides)
    return build_child_token(**params)


def signed_link(payload: dict, key: p256.KeyPair, header: dict | None = None) -> str:
    hdr = {"alg": "ES256", "typ": "at+jwt"}
    if header:
        hdr.update(header)
    return sign_jws(hdr, payload, key)


class DelegationTests(unittest.TestCase):
    def setUp(self):
        self.jwks = {ROOT_KID: jwk_from_keypair(ROOT_ISSUER)}

    def verify(self, tokens, **overrides):
        kwargs = dict(root_jwks=self.jwks, now=NOW)
        kwargs.update(overrides)
        return verify_delegation_chain(tokens, **kwargs)

    def assertCode(self, code, tokens, **overrides):
        with self.assertRaises(DelegationError) as ctx:
            self.verify(tokens, **overrides)
        self.assertEqual(ctx.exception.code, code, msg=str(ctx.exception))

    def test_valid_three_link_chain_records_effective_scope_and_digests(self):
        root = root_token()
        c1 = child1_token(root)
        c2 = child2_token(c1)
        record = self.verify([root, c1, c2], requested_scope="files:read:docs/q4.txt", audience=CHAIN_AUD)
        self.assertEqual(record["schema"], "qat-agent-delegation.verified/1")
        self.assertEqual(record["depth"], 2)
        self.assertEqual(record["max_depth"], 2)
        self.assertEqual(record["root"]["kid"], ROOT_KID)
        self.assertEqual(record["root"]["sub"], "agent:a")
        self.assertEqual(record["leaf"]["sub"], "agent:c")
        self.assertEqual(record["effective_scope"], ["files:read:docs/q4.txt"])
        self.assertEqual(record["effective_constraints"], CHILD2_CONSTRAINTS)
        self.assertEqual(record["evaluated_scope"], {"requested": ["files:read:docs/q4.txt"], "allowed": True})
        self.assertEqual(len(record["chain_token_sha256"]), 3)
        self.assertTrue(record["effective_scope_digest"].startswith("sha256:"))
        self.assertTrue(record["record_digest"].startswith("sha256:"))
        self.assertEqual(record["expires_at"], NOW + 600)

    def test_root_only_chain_is_valid(self):
        record = self.verify([root_token()])
        self.assertEqual(record["depth"], 0)
        self.assertEqual(record["effective_scope"], ["files:read:*", "files:write:reports/*", "tools:call"])

    def test_requested_scope_outside_leaf_is_rejected(self):
        root = root_token()
        c1 = child1_token(root)
        c2 = child2_token(c1)
        self.assertCode("delegation.requested_scope", [root, c1, c2], requested_scope="files:read:docs/other.txt")
        self.assertCode("delegation.requested_scope", [root, c1, c2], requested_scope="files:write:reports/q4/x")
        self.assertCode("delegation.requested_scope", [root, c1], requested_scope="files:read:*")

    def test_splice_or_reparent_is_rejected(self):
        root = root_token()
        other_root = root_token(jti="root-jti-00000002")
        c1_spliced = child1_token(other_root)
        self.assertCode("delegation.par_hash", [root, c1_spliced])
        # A child minted for the first root cannot be reparented under the other root.
        self.assertCode("delegation.par_hash", [other_root, child1_token(root)])
        # The legitimately paired chain still verifies: the rejection above is splice-specific.
        self.verify([other_root, c1_spliced])

    def test_scope_widening_is_rejected(self):
        root = root_token()
        self.assertCode("delegation.scope_widened", [root, child1_token(root, scope="files:admin:all")])
        self.assertCode("delegation.scope_widened", [root, child1_token(root, scope="files:*")])
        self.assertCode("delegation.scope_widened", [root, child1_token(root, scope="tools:call admin:root")])

    def test_malformed_wildcard_is_rejected(self):
        root = root_token()
        self.assertCode("delegation.scope", [root, child1_token(root, scope="files:re*")])
        self.assertCode("delegation.scope", [root, child1_token(root, scope="files:**")])

    def test_constraint_drop_or_widening_is_rejected(self):
        root = root_token()
        dropped = dict(CHILD1_CONSTRAINTS)
        dropped.pop("min_confidence")
        self.assertCode("delegation.constraint_dropped", [root, child1_token(root, constraints=dropped)])
        for key, bad in (
            ("max_amount", 150),
            ("min_confidence", 4),
            ("one_of_region", ["eu", "ap"]),
            ("rank", 3),
        ):
            widened = dict(CHILD1_CONSTRAINTS)
            widened[key] = bad
            self.assertCode("delegation.constraint_widened", [root, child1_token(root, constraints=widened)])

    def test_child_may_add_new_tighter_constraints(self):
        root = root_token()
        tighter = dict(CHILD1_CONSTRAINTS)
        tighter["max_calls"] = 3
        record = self.verify([root, child1_token(root, constraints=tighter)])
        self.assertEqual(record["effective_constraints"]["max_calls"], 3)

    def test_unknown_constraint_name_is_rejected(self):
        root = root_token()
        self.assertCode(
            "delegation.constraint_unknown",
            [root, child1_token(root, constraints={"max_amount": 10, "anything": 1})],
        )

    def test_expiry_extension_is_rejected(self):
        root = root_token()
        self.assertCode("delegation.exp", [root, child1_token(root, exp=NOW + 4000)])

    def test_depth_limit_increase_or_excess_is_rejected(self):
        root = root_token()
        self.assertCode("delegation.depth_limit", [root, child1_token(root, del_max_depth=4)])
        self.assertCode("delegation.depth", [root, child1_token(root, del_max_depth=0)])
        # depth skip: child claims del_depth 2 instead of 1
        root_parts = decode_jws(root)
        par_hash = b64u_encode(hashlib.sha256(root_parts.signing_input).digest())
        c1 = decode_jws(child1_token(root)).payload
        bad_payload = dict(c1)
        bad_payload["par_hash"] = par_hash
        bad_payload["del_depth"] = 2
        bad_payload["del_max_depth"] = 3
        self.assertCode("delegation.depth", [root, signed_link(bad_payload, AGENT_A)])

    def test_wrong_signer_issuer_audience_iat_and_jti(self):
        root = root_token()
        self.assertCode("delegation.sig", [root, flip_signature(child1_token(root))])
        # child signed by a key that is not the parent's holder key
        self.assertCode("delegation.sig", [root, child1_token(root, parent_holder_key=AGENT_C)])
        # child issuer does not equal parent sub
        self.assertCode("delegation.issuer", [root, child1_token(root, iss="agent:z")])
        self.assertCode("delegation.audience", [root, child1_token(root, aud="https://other.example/rpc")])
        self.assertCode("delegation.audience", [root], audience="https://other.example/rpc")
        self.assertCode("delegation.iat", [root, child1_token(root, iat=NOW - 100)])
        self.assertCode("delegation.jti", [root, child1_token(root, jti="root-jti-00000001")])

    def test_root_pin_and_root_shape_are_enforced(self):
        self.assertCode("delegation.kid", [root_token(issuer_kid="unknown-kid")])
        self.assertCode("delegation.sig", [root_token(issuer_key=ROGUE)])
        # a root that claims a par_hash is rejected
        payload = decode_jws(root_token()).payload
        payload["par_hash"] = b64u_encode(b"\x00" * 32)
        self.assertCode("delegation.par_hash", [signed_link(payload, ROOT_ISSUER, {"kid": ROOT_KID})])
        payload = decode_jws(root_token()).payload
        payload["del_depth"] = 1
        payload["del_max_depth"] = 3
        self.assertCode("delegation.depth", [signed_link(payload, ROOT_ISSUER, {"kid": ROOT_KID})])

    def test_expired_leaf_and_oversized_chain_are_rejected(self):
        root = root_token()
        c1 = child1_token(root)
        self.assertCode("delegation.exp", [root, c1, child2_token(c1, exp=NOW - 1)])
        self.assertCode("delegation.empty", [])
        self.assertCode("delegation.depth_limit", [root] * 17)

    def test_parent_remains_valid_after_child_minted_is_not_checked(self):
        # Honest limit documented: verifying the parent alone still succeeds.
        root = root_token()
        child1_token(root)
        record = self.verify([root])
        self.assertEqual(record["depth"], 0)

    def test_wildcard_segment_boundary(self):
        root = root_token()
        # files:read:* covers files:read:a:b, not files:reader:x
        self.assertCode("delegation.scope_widened", [root, child1_token(root, scope="files:reader:x")])
        self.verify([root, child1_token(root, scope="files:read:docs/deep/file.txt")])


if __name__ == "__main__":
    unittest.main()
