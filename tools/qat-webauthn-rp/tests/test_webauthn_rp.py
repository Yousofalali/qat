from __future__ import annotations

import contextlib
import hashlib
import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parents[1]
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import cbor_codec  # noqa: E402
import demo_cli  # noqa: E402
import p256_math  # noqa: E402
import rp_server  # noqa: E402
import synthetic_authenticator  # noqa: E402
import webauthn_rp as wrp  # noqa: E402
from synthetic_authenticator import SyntheticAuthenticator  # noqa: E402


def _b64(raw: bytes) -> str:
    return wrp.b64url_encode(raw)


def _unb64(value: str) -> bytes:
    return wrp.b64url_decode("test", value, 1_000_000)


def _options(rp_id: str = "localhost", challenge: bytes | None = None) -> dict:
    return {
        "challenge": _b64(challenge if challenge is not None else os.urandom(32)),
        "rp": {"id": rp_id, "name": "Test RP"},
    }


def _modify_client_data(credential: dict, mutate) -> None:
    raw = _unb64(credential["response"]["clientDataJSON"])
    data = json.loads(raw)
    mutate(data)
    credential["response"]["clientDataJSON"] = _b64(
        json.dumps(data, separators=(",", ":")).encode("utf-8")
    )


def _modify_attestation(credential: dict, mutate) -> None:
    raw = _unb64(credential["response"]["attestationObject"])
    value = cbor_codec.loads(raw)
    mutate(value)
    credential["response"]["attestationObject"] = _b64(cbor_codec.dumps(value))


@contextlib.contextmanager
def running_server(data_dir: Path, *, qat_exe: str | None = None, data_dir_label: str = ""):
    config = rp_server.RpConfig(
        data_dir=data_dir,
        origin="http://localhost:8788",
        rp_id="localhost",
        audience=demo_cli.DEMO_AUDIENCE,
        allowed_operations=("*",),
        qat_exe=qat_exe,
    )
    httpd = rp_server.make_server(config, port=0, quiet=True)
    thread = threading.Thread(
        target=httpd.serve_forever,
        kwargs={"poll_interval": 0.02},
        daemon=True,
    )
    thread.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def http_json(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, object, str, dict[str, str]]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    raw_body = b""
    request_headers = dict(headers or {})
    if body is not None:
        raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
        request_headers.setdefault("Content-Length", str(len(raw_body)))
    try:
        connection.request(
            method,
            path,
            body=raw_body if body is not None else None,
            headers=request_headers,
        )
        response = connection.getresponse()
        raw = response.read()
        text = raw.decode("utf-8", "replace")
        try:
            parsed = json.loads(text) if text else None
        except json.JSONDecodeError:
            parsed = None
        return response.status, parsed, text, dict(response.getheaders())
    finally:
        connection.close()


class CBORCodecTests(unittest.TestCase):
    def test_roundtrip_nested_values_and_tags(self):
        value = {
            1: 2,
            3: -7,
            -1: 1,
            -2: b"\x00\xff\x10",
            "fmt": "none",
            "list": [True, False, None, 0, 23, 24, 255, 65536, -65537, cbor_codec.CBORTag(18, b"x")],
        }
        encoded = cbor_codec.dumps(value)
        decoded = cbor_codec.loads(encoded)
        self.assertEqual(decoded, value)
        self.assertEqual(cbor_codec.dumps(decoded), encoded)

    def test_decode_accepts_non_canonical_map_order(self):
        # {"b": 1, "a": 2} in insertion order b, a (not canonical bytewise order).
        raw = b"\xa2\x61b\x01\x61a\x02"
        self.assertEqual(cbor_codec.loads(raw), {"b": 1, "a": 2})

    def test_rejects_trailing_bytes(self):
        with self.assertRaises(cbor_codec.CBORError):
            cbor_codec.loads(cbor_codec.dumps(1) + b"\x00")

    def test_rejects_duplicate_map_keys(self):
        with self.assertRaisesRegex(cbor_codec.CBORError, "duplicate map key"):
            cbor_codec.loads(b"\xa2\x01\x02\x01\x03")

    def test_rejects_indefinite_length_items(self):
        with self.assertRaisesRegex(cbor_codec.CBORError, "indefinite-length"):
            cbor_codec.loads(b"\x9f\x01\xff")

    def test_rejects_excessive_nesting(self):
        raw = b"\x81" * (cbor_codec.MAX_CBOR_DEPTH + 3) + b"\x00"
        with self.assertRaisesRegex(cbor_codec.CBORError, "depth"):
            cbor_codec.loads(raw)

    def test_decode_from_returns_exact_end_offset(self):
        prefix = b"prefix"
        encoded = cbor_codec.dumps({1: 2, -2: b"ab"})
        suffix = b"tail"
        value, end = cbor_codec.decode_from(prefix + encoded + suffix, len(prefix))
        self.assertEqual(value, {1: 2, -2: b"ab"})
        self.assertEqual(end, len(prefix) + len(encoded))

    def test_rejects_empty_input_and_oversize(self):
        with self.assertRaises(cbor_codec.CBORError):
            cbor_codec.loads(b"")
        with self.assertRaisesRegex(cbor_codec.CBORError, "byte limit"):
            cbor_codec.loads(b"\x00\x00", max_bytes=1)


class P256AndSyntheticAuthenticatorTests(unittest.TestCase):
    def test_generated_key_is_on_curve_and_serializes_to_sec1(self):
        key = p256_math.KeyPair.generate()
        self.assertTrue(p256_math.is_on_curve(key.x, key.y))
        sec1 = key.public_key_uncompressed()
        self.assertEqual(len(sec1), 65)
        self.assertEqual(sec1[0], 0x04)
        self.assertEqual(sec1[1:33], key.x_bytes())
        self.assertEqual(sec1[33:], key.y_bytes())

    def test_es256_der_signature_self_verifies_and_is_low_s(self):
        key = p256_math.KeyPair.generate()
        message = b"webauthn assertion synthetic test"
        signature = p256_math.sign_sha256(message, key.d)
        self.assertTrue(p256_math.verify_sha256(message, (key.x, key.y), signature))
        self.assertFalse(p256_math.verify_sha256(message + b"!", (key.x, key.y), signature))
        r, s = p256_math.decode_der_signature(signature)
        self.assertTrue(1 <= r < p256_math.N)
        self.assertTrue(1 <= s <= p256_math.N // 2)

    def test_synthetic_assertion_matches_qat_shape_and_verifies_locally(self):
        authenticator = SyntheticAuthenticator(rp_id="localhost", origin="http://localhost:8788")
        options = _options()
        payload = authenticator.assertion_payload(options)
        self.assertEqual(tuple(payload.keys()), wrp.QAT_ASSERTION_KEYS)
        auth_data = _unb64(payload["authenticator_data_b64url"])
        client_raw = _unb64(payload["client_data_json_b64url"])
        signature = _unb64(payload["signature_b64url"])
        client = json.loads(client_raw)
        self.assertEqual(client["type"], "webauthn.get")
        self.assertEqual(client["challenge"], options["challenge"])
        self.assertEqual(client["origin"], "http://localhost:8788")
        self.assertIs(client["crossOrigin"], False)
        self.assertEqual(auth_data[:32], hashlib.sha256(b"localhost").digest())
        self.assertEqual(auth_data[32], 0x05)
        self.assertEqual(int.from_bytes(auth_data[33:37], "big"), 1)
        signed = auth_data + hashlib.sha256(client_raw).digest()
        self.assertTrue(
            p256_math.verify_sha256(signed, (authenticator.keypair.x, authenticator.keypair.y), signature)
        )


class COSEAndRegistrationTests(unittest.TestCase):
    def setUp(self):
        self.rp_id = "localhost"
        self.origin = "http://localhost:8788"
        self.options = _options(self.rp_id)
        self.authenticator = SyntheticAuthenticator(rp_id=self.rp_id, origin=self.origin)

    def _credential(self, **kwargs):
        return self.authenticator.registration_credential(self.options, **kwargs)

    def _verify(self, credential=None, *, expected_challenge=None, expected_origin=None, expected_rp_id=None):
        return wrp.verify_registration_response(
            credential if credential is not None else self._credential(),
            expected_challenge=expected_challenge or self.options["challenge"],
            expected_origin=expected_origin or self.origin,
            expected_rp_id=expected_rp_id or self.rp_id,
            now_unix=1_800_000_000,
        )

    def assertCode(self, expected_code: str, fn, *args, **kwargs):
        with self.assertRaises(wrp.CeremonyError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, expected_code)
        return caught.exception

    def test_cose_es256_key_extraction(self):
        parsed = wrp.parse_cose_es256_key(self.authenticator.cose_public_key())
        self.assertEqual(parsed["algorithm"], "ES256")
        self.assertEqual(parsed["cose_alg"], -7)
        self.assertEqual(parsed["public_key_hex"], self.authenticator.keypair.public_key_uncompressed().hex())
        self.assertEqual(len(parsed["public_key_sec1"]), 65)

    def test_cose_rejects_wrong_algorithm_key_type_and_curve(self):
        base = dict(self.authenticator.cose_public_key())
        self.assertCode("unsupported_cose_algorithm", wrp.parse_cose_es256_key, {**base, 3: -8})
        self.assertCode("unsupported_cose_key_type", wrp.parse_cose_es256_key, {**base, 1: 3})
        self.assertCode("unsupported_cose_curve", wrp.parse_cose_es256_key, {**base, -1: 2})

    def test_cose_rejects_malformed_short_and_off_curve_keys(self):
        base = dict(self.authenticator.cose_public_key())
        missing = dict(base)
        del missing[-2]
        self.assertCode("cose_key_malformed", wrp.parse_cose_es256_key, missing)
        self.assertCode("cose_key_malformed", wrp.parse_cose_es256_key, {**base, -2: b"\x01" * 31})
        bad_y = bytearray(base[-3])
        for offset in range(1, 20):
            candidate = int.from_bytes(base[-3], "big") + offset
            if not p256_math.is_on_curve(int.from_bytes(base[-2], "big"), candidate):
                bad_y = candidate.to_bytes(32, "big")
                break
        else:
            self.fail("could not construct off-curve y coordinate")
        self.assertCode("cose_key_not_on_curve", wrp.parse_cose_es256_key, {**base, -3: bytes(bad_y)})

    def test_registration_full_verification_success(self):
        evidence = self._verify()
        self.assertEqual(evidence["schema"], wrp.REGISTRATION_EVIDENCE_SCHEMA)
        self.assertEqual(evidence["verified_at_unix"], 1_800_000_000)
        self.assertEqual(evidence["rp_id"], self.rp_id)
        self.assertTrue(evidence["rp_id_hash_verified"])
        self.assertEqual(evidence["origin"], self.origin)
        self.assertTrue(evidence["origin_verified"])
        self.assertEqual(evidence["flags_raw"], 0x45)
        self.assertTrue(evidence["user_present"])
        self.assertTrue(evidence["user_verified"])
        self.assertTrue(evidence["attested_credential_data"])
        self.assertFalse(evidence["extensions_present"])
        self.assertFalse(evidence["extensions_verified"])
        self.assertEqual(evidence["sign_count"], 0)
        self.assertEqual(evidence["aaguid"], "00000000-0000-0000-0000-000000000000")
        self.assertEqual(evidence["credential_id_b64url"], self.authenticator.credential_id_b64url())
        self.assertEqual(evidence["credential_id_hex"], self.authenticator.credential_id.hex())
        self.assertEqual(evidence["algorithm"], "ES256")
        self.assertEqual(evidence["cose_alg"], -7)
        self.assertEqual(evidence["public_key_hex"], self.authenticator.keypair.public_key_uncompressed().hex())
        self.assertEqual(evidence["attestation_format"], "none")
        self.assertFalse(evidence["attestation_statement_present"])
        self.assertFalse(evidence["attestation_verified"])
        self.assertEqual(evidence["attestation_verification"], "unsupported")
        self.assertIn("NOT verified", evidence["attestation_note"])

    def test_registration_with_extension_data_parses_and_marks_unverified(self):
        credential = self._credential(extensions={1: True})
        evidence = self._verify(credential)
        self.assertTrue(evidence["extensions_present"])
        self.assertFalse(evidence["extensions_verified"])
        self.assertEqual(evidence["flags_raw"], 0xC5)

    def test_registration_labels_non_none_attestation_unsupported(self):
        credential = self._credential(
            fmt="packed",
            att_stmt={"alg": -7, "sig": b"\x01\x02\x03", "x5c": [b"fake-certificate"]},
        )
        evidence = self._verify(credential)
        self.assertEqual(evidence["attestation_format"], "packed")
        self.assertTrue(evidence["attestation_statement_present"])
        self.assertTrue(evidence["attestation_statement_cbor_sha256"].startswith("sha256:"))
        self.assertFalse(evidence["attestation_verified"])
        self.assertEqual(evidence["attestation_verification"], "unsupported")

    def test_registration_rejects_rp_id_mismatch(self):
        credential = self._credential(rp_id="other.localhost")
        self.assertCode("rp_id_mismatch", self._verify, credential)

    def test_registration_rejects_missing_up_and_uv(self):
        # AT + UV, no UP
        self.assertCode("user_present_missing", self._verify, self._credential(flags=0x44))
        # UP + AT, no UV
        self.assertCode("user_verified_missing", self._verify, self._credential(flags=0x41))

    def test_registration_rejects_missing_attested_credential_flag(self):
        self.assertCode(
            "attested_credential_data_missing",
            self._verify,
            self._credential(flags=0x05),
        )

    def test_registration_rejects_challenge_mismatch(self):
        other_challenge = _b64(os.urandom(32))
        self.assertCode(
            "challenge_mismatch",
            self._verify,
            expected_challenge=other_challenge,
        )

    def test_registration_rejects_origin_mismatch(self):
        credential = self._credential(origin="http://evil.example")
        self.assertCode("origin_mismatch", self._verify, credential)

    def test_registration_accepts_extra_client_data_and_rejects_bad_type_or_cross_origin(self):
        wrong_type = self._credential()
        _modify_client_data(wrong_type, lambda data: data.__setitem__("type", "webauthn.get"))
        self.assertCode("client_data_type_mismatch", self._verify, wrong_type)

        cross_origin = self._credential()
        _modify_client_data(cross_origin, lambda data: data.__setitem__("crossOrigin", True))
        self.assertCode("cross_origin_rejected", self._verify, cross_origin)

        missing_cross = self._credential()
        _modify_client_data(missing_cross, lambda data: data.pop("crossOrigin"))
        self.assertCode("invalid_client_data_fields", self._verify, missing_cross)

        extra_field = self._credential()
        _modify_client_data(
            extra_field,
            lambda data: data.__setitem__(
                "other_keys_can_be_added_here",
                "do not compare clientDataJSON against a template",
            ),
        )
        evidence = self._verify(extra_field)
        self.assertTrue(evidence["origin_verified"])
        self.assertTrue(evidence["rp_id_hash_verified"])

    def test_registration_rejects_credential_id_mismatch(self):
        credential = self._credential()
        other = _b64(b"different-credential-id")
        credential["id"] = other
        credential["rawId"] = other
        self.assertCode("credential_id_mismatch", self._verify, credential)

        unmatched_id = self._credential()
        unmatched_id["id"] = other
        self.assertCode("credential_id_mismatch", self._verify, unmatched_id)

    def test_registration_rejects_unsupported_cose_algorithm(self):
        bad_key = dict(self.authenticator.cose_public_key())
        bad_key[3] = -8
        credential = self._credential(cose_key=bad_key)
        self.assertCode("unsupported_cose_algorithm", self._verify, credential)

    def test_registration_rejects_trailing_and_truncated_auth_data(self):
        trailing = self._credential()
        _modify_attestation(trailing, lambda value: value.__setitem__("authData", value["authData"] + b"\x00"))
        self.assertCode("auth_data_trailing_bytes", self._verify, trailing)

        truncated = self._credential()
        _modify_attestation(truncated, lambda value: value.__setitem__("authData", value["authData"][:5]))
        self.assertCode("auth_data_too_short", self._verify, truncated)

    def test_registration_rejects_malformed_attestation_object(self):
        top_extra = self._credential()

        def add_extra(value):
            value["extra"] = 1

        _modify_attestation(top_extra, add_extra)
        self.assertCode("attestation_object_malformed", self._verify, top_extra)

        not_cbor = self._credential()
        not_cbor["response"]["attestationObject"] = _b64(b"\xff")
        self.assertCode("attestation_object_cbor_invalid", self._verify, not_cbor)

    def test_registration_rejects_noncanonical_base64url(self):
        credential = self._credential()
        credential["rawId"] += "="
        credential["id"] = credential["rawId"]
        self.assertCode("invalid_base64url", self._verify, credential)


class RegistryAndAssertionShapeTests(unittest.TestCase):
    def setUp(self):
        self.options = _options()
        self.authenticator = SyntheticAuthenticator(rp_id="localhost", origin="http://localhost:8788")
        credential = self.authenticator.registration_credential(self.options)
        self.evidence = wrp.verify_registration_response(
            credential,
            expected_challenge=self.options["challenge"],
            expected_origin="http://localhost:8788",
            expected_rp_id="localhost",
            now_unix=1_800_000_000,
        )

    def test_registry_entry_exact_qat_shape_and_values(self):
        entry = wrp.build_registry_entry(
            self.evidence,
            approver_id="local:demo-approver",
            approver_role="local-approver",
            audience="qat.localhost",
            allowed_operations=("payments.*",),
            validity_seconds=86400,
            now_unix=1_800_000_000,
        )
        self.assertEqual(tuple(entry.keys()), wrp.QAT_REGISTRY_ENTRY_KEYS)
        self.assertEqual(entry["credential_id_b64url"], self.authenticator.credential_id_b64url())
        self.assertEqual(entry["algorithm"], "ES256")
        self.assertEqual(entry["public_key_hex"], self.authenticator.keypair.public_key_uncompressed().hex())
        self.assertEqual(entry["allowed_audiences"], ["qat.localhost"])
        self.assertEqual(entry["allowed_rp_ids"], ["localhost"])
        self.assertEqual(entry["allowed_origins"], ["http://localhost:8788"])
        self.assertEqual(entry["allowed_operations"], ["payments.*"])
        self.assertEqual(entry["allowed_side_effect_classes"], ["read_only", "reversible", "irreversible"])
        self.assertEqual(entry["not_before_unix"], 1_799_999_940)
        self.assertEqual(entry["not_after_unix"], 1_800_086_400)
        self.assertEqual(entry["status"], "active")
        self.assertEqual(entry["last_sign_count"], 0)
        doc = wrp.registry_document([entry])
        self.assertEqual(doc["schema"], wrp.QAT_CREDENTIAL_REGISTRY_SCHEMA)
        self.assertEqual(len(doc["credentials"]), 1)
        reparsed = json.loads(json.dumps(doc))
        self.assertEqual(tuple(reparsed["credentials"][0].keys()), wrp.QAT_REGISTRY_ENTRY_KEYS)

    def test_registry_entry_rejects_bad_key_and_configuration(self):
        bad_evidence = dict(self.evidence)
        bad_evidence["public_key_hex"] = "00" * 65
        with self.assertRaises(wrp.CeremonyError) as caught:
            wrp.build_registry_entry(
                bad_evidence,
                approver_id="local:demo-approver",
                approver_role="local-approver",
                audience="qat.localhost",
                allowed_operations=("*",),
            )
        self.assertEqual(caught.exception.code, "cose_key_malformed")
        with self.assertRaises(wrp.CeremonyError) as caught:
            wrp.build_registry_entry(
                self.evidence,
                approver_id="local:demo-approver",
                approver_role="local-approver",
                audience="qat.localhost",
                allowed_operations=(),
            )
        self.assertEqual(caught.exception.code, "invalid_configuration")

    def test_approval_digest_challenge_roundtrip(self):
        digest = "sha256:" + hashlib.sha256(b"approval").hexdigest()
        challenge = wrp.approval_digest_to_challenge(digest)
        self.assertEqual(_unb64(challenge), bytes.fromhex(digest[7:]))
        self.assertEqual(wrp.challenge_to_approval_digest(challenge), digest)
        for bad in ("", digest.upper(), digest[7:], "sha256:" + "a" * 63, "sha256:" + "g" * 64):
            with self.assertRaises(wrp.CeremonyError) as caught:
                wrp.approval_digest_to_challenge(bad)
            self.assertEqual(caught.exception.code, "invalid_approval_digest")

    def test_normalize_qat_assertion_exact_fields_and_base64(self):
        payload = self.authenticator.assertion_payload(self.options)
        self.assertEqual(wrp.normalize_qat_assertion(payload), payload)

        extra = dict(payload)
        extra["sign_count"] = 1
        with self.assertRaises(wrp.CeremonyError) as caught:
            wrp.normalize_qat_assertion(extra)
        self.assertEqual(caught.exception.code, "assertion_fields_invalid")

        missing = dict(payload)
        del missing["signature_b64url"]
        with self.assertRaises(wrp.CeremonyError) as caught:
            wrp.normalize_qat_assertion(missing)
        self.assertEqual(caught.exception.code, "assertion_fields_invalid")

        padded = dict(payload)
        padded["signature_b64url"] += "="
        with self.assertRaises(wrp.CeremonyError) as caught:
            wrp.normalize_qat_assertion(padded)
        self.assertEqual(caught.exception.code, "invalid_base64url")


class HttpServerTests(unittest.TestCase):
    def _register(self, port: int, httpd, *, authenticator: SyntheticAuthenticator | None = None):
        status, options, raw, _ = http_json(port, "POST", "/api/register/options", {})
        self.assertEqual(status, 200, raw)
        self.assertEqual(options["pubKeyCredParams"], [{"type": "public-key", "alg": -7}])
        selection = options["authenticatorSelection"]
        self.assertEqual(selection["userVerification"], "required")
        self.assertEqual(selection["residentKey"], "preferred")
        self.assertIs(selection["requireResidentKey"], False)
        self.assertEqual(options["attestation"], "none")
        authenticator = authenticator or SyntheticAuthenticator(
            rp_id=options["rp"]["id"],
            origin=httpd.config.origin,
        )
        credential = authenticator.registration_credential(options)
        status, result, raw, _ = http_json(
            port, "POST", "/api/register/verify", {"credential": credential}
        )
        self.assertEqual(status, 200, raw)
        return authenticator, result, credential

    def test_serves_page_static_assets_csp_and_health(self):
        with tempfile.TemporaryDirectory() as temp:
            with running_server(Path(temp)) as httpd:
                port = httpd.server_address[1]
                status, parsed, html, headers = http_json(port, "GET", "/")
                self.assertEqual(status, 200)
                self.assertIn("Local WebAuthn RP", html)
                self.assertIn("navigator.credentials.create", json.dumps(http_json(port, "GET", "/app.js")[2]))
                self.assertIn("navigator.credentials.get", http_json(port, "GET", "/app.js")[2])
                self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))
                self.assertEqual(headers.get("X-Frame-Options"), "DENY")

                status, health, raw, _ = http_json(port, "GET", "/api/health")
                self.assertEqual(status, 200, raw)
                self.assertEqual(health["origin"], httpd.config.origin)
                self.assertEqual(health["rp_id"], "localhost")
                self.assertFalse(health["qat_available"])
                self.assertEqual(health["attestation_verification"], "unsupported")

                status, registry, _, _ = http_json(port, "GET", "/api/registry")
                self.assertEqual(status, 200)
                self.assertEqual(registry["schema"], wrp.QAT_CREDENTIAL_REGISTRY_SCHEMA)
                self.assertEqual(registry["credentials"], [])
                status, missing, _, _ = http_json(port, "GET", "/api/demo-context")
                self.assertEqual(status, 404)
                self.assertEqual(missing["error"]["code"], "demo_context_missing")

    def test_http_registration_flow_consumes_challenge_and_persists_registry(self):
        with tempfile.TemporaryDirectory() as temp:
            work_dir = Path(temp)
            with running_server(work_dir) as httpd:
                port = httpd.server_address[1]
                authenticator, result, credential = self._register(port, httpd)
                self.assertTrue(result["ok"])
                self.assertIs(result["attestation_verified"], False)
                self.assertEqual(result["attestation_verification"], "unsupported")
                evidence = result["registration_evidence"]
                self.assertTrue(evidence["rp_id_hash_verified"])
                self.assertTrue(evidence["user_present"])
                self.assertTrue(evidence["user_verified"])
                self.assertEqual(evidence["algorithm"], "ES256")
                entry = result["registry_entry"]
                self.assertEqual(tuple(entry.keys()), wrp.QAT_REGISTRY_ENTRY_KEYS)
                self.assertEqual(entry["allowed_origins"], [httpd.config.origin])
                self.assertTrue((work_dir / "registry.json").is_file())
                sidecar = Path(result["registration_record_path"])
                self.assertTrue(sidecar.is_file())
                sidecar_doc = json.loads(sidecar.read_text(encoding="utf-8"))
                self.assertEqual(sidecar_doc["evidence"]["attestation_verification"], "unsupported")

                registry_doc = json.loads((work_dir / "registry.json").read_text(encoding="utf-8"))
                self.assertEqual(registry_doc["schema"], wrp.QAT_CREDENTIAL_REGISTRY_SCHEMA)
                self.assertEqual(registry_doc["credentials"], [entry])
                status, registry, _, _ = http_json(port, "GET", "/api/registry")
                self.assertEqual(status, 200)
                self.assertEqual(registry["registration_count"], 1)
                self.assertEqual(registry["credentials"][0], entry)

                # Replaying the exact registration response must fail: challenge consumed.
                status, replay, _, _ = http_json(
                    port, "POST", "/api/register/verify", {"credential": credential}
                )
                self.assertEqual(status, 400)
                self.assertEqual(replay["error"]["code"], "challenge_invalid_or_replayed")

    def test_http_registration_rejects_duplicate_credential_on_fresh_challenge(self):
        with tempfile.TemporaryDirectory() as temp:
            with running_server(Path(temp)) as httpd:
                port = httpd.server_address[1]
                authenticator, first, _ = self._register(port, httpd)
                self.assertTrue(first["ok"])
                status, options, raw, _ = http_json(port, "POST", "/api/register/options", {})
                self.assertEqual(status, 200, raw)
                self.assertEqual(
                    options["excludeCredentials"],
                    [{"type": "public-key", "id": authenticator.credential_id_b64url()}],
                )
                credential = authenticator.registration_credential(options)
                status, duplicate, _, _ = http_json(
                    port, "POST", "/api/register/verify", {"credential": credential}
                )
                self.assertEqual(status, 409)
                self.assertEqual(duplicate["error"]["code"], "credential_already_registered")
                registry_doc = json.loads((Path(temp) / "registry.json").read_text(encoding="utf-8"))
                self.assertEqual(len(registry_doc["credentials"]), 1)

    def test_http_assertion_save_only_flow_and_intent_replay(self):
        with tempfile.TemporaryDirectory() as temp:
            work_dir = Path(temp)
            digest = "sha256:" + hashlib.sha256(b"http-save-only").hexdigest()
            with running_server(work_dir) as httpd:
                port = httpd.server_address[1]
                status, body, _, _ = http_json(
                    port,
                    "POST",
                    "/api/assertion/options",
                    {"approval_digest": digest},
                )
                self.assertEqual(status, 409)
                self.assertEqual(body["error"]["code"], "no_registered_credentials")

                authenticator, registration, _ = self._register(port, httpd)
                status, options, raw, _ = http_json(
                    port,
                    "POST",
                    "/api/assertion/options",
                    {"approval_digest": digest},
                )
                self.assertEqual(status, 200, raw)
                self.assertEqual(options["challenge"], wrp.approval_digest_to_challenge(digest))
                self.assertEqual(options["rpId"], "localhost")
                self.assertEqual(options["userVerification"], "required")
                self.assertEqual(
                    options["allowCredentials"],
                    [{"type": "public-key", "id": authenticator.credential_id_b64url()}],
                )
                assertion = authenticator.assertion_payload(options)
                status, result, raw, _ = http_json(
                    port,
                    "POST",
                    "/api/assertion/finish",
                    {"assertion": assertion, "verify_with_qat": False},
                )
                self.assertEqual(status, 200, raw)
                self.assertTrue(result["ok"])
                self.assertTrue(result["saved"])
                self.assertFalse(result["qat"]["attempted"])
                saved = json.loads((work_dir / "assertion.json").read_text(encoding="utf-8"))
                self.assertEqual(saved, assertion)
                self.assertEqual(tuple(saved.keys()), wrp.QAT_ASSERTION_KEYS)
                self.assertTrue(Path(result["assertion_snapshot_path"]).is_file())

                status, replay, _, _ = http_json(
                    port,
                    "POST",
                    "/api/assertion/finish",
                    {"assertion": assertion, "verify_with_qat": False},
                )
                self.assertEqual(status, 409)
                self.assertEqual(replay["error"]["code"], "assertion_intent_missing_or_replayed")

    def test_http_validates_digest_assertion_fields_and_local_headers(self):
        with tempfile.TemporaryDirectory() as temp:
            with running_server(Path(temp)) as httpd:
                port = httpd.server_address[1]
                status, body, _, _ = http_json(
                    port, "POST", "/api/assertion/options", {"approval_digest": "not-a-digest"}
                )
                self.assertEqual(status, 400)
                self.assertEqual(body["error"]["code"], "invalid_approval_digest")

                status, bad_body, _, _ = http_json(
                    port,
                    "POST",
                    "/api/assertion/finish",
                    {"assertion": {"credential_id_b64url": "abc"}},
                )
                self.assertEqual(status, 400)
                self.assertEqual(bad_body["error"]["code"], "assertion_fields_invalid")

                status, host_body, _, _ = http_json(
                    port, "GET", "/api/health", headers={"Host": "evil.example"}
                )
                self.assertEqual(status, 403)
                self.assertEqual(host_body["error"]["code"], "host_not_allowed")

                status, origin_body, _, _ = http_json(
                    port,
                    "POST",
                    "/api/register/options",
                    {},
                    headers={"Origin": "http://evil.example"},
                )
                self.assertEqual(status, 403)
                self.assertEqual(origin_body["error"]["code"], "origin_header_rejected")


@unittest.skipUnless(rp_server.resolve_qat_exe(), "compiled qat executable not available")
class QatCliIntegrationTests(unittest.TestCase):
    def test_synthetic_demo_runs_through_real_qat_cli_and_rejects_replays(self):
        qat_exe = rp_server.resolve_qat_exe()
        with tempfile.TemporaryDirectory() as temp:
            summary = demo_cli.run_synthetic_demo(
                work_dir=Path(temp),
                qat_exe=qat_exe,
                port=0,
            )
            self.assertTrue(summary["ok"])
            self.assertTrue(all(summary["checks"].values()))
            self.assertEqual(
                summary["qat_verification_record"]["schema"],
                "qat-approval.registry-verified/1",
            )
            self.assertTrue(summary["qat_verification_record"]["single_use_consumed"])
            self.assertEqual(summary["qat_verification_record"]["sign_count"], 1)
            self.assertEqual(summary["registry_after"]["credentials"][0]["last_sign_count"], 1)
            self.assertEqual(summary["server_replay"]["status"], 409)
            self.assertIn("signature counter regression", summary["qat_replay"]["output"])
            self.assertIn("ticket_replayed", summary["qat_single_use_replay"]["output"])
            self.assertFalse(summary["registration_evidence"]["attestation_verified"])
            self.assertEqual(
                summary["registration_evidence"]["attestation_verification"], "unsupported"
            )
            for name in (
                "registry.json",
                "envelope.json",
                "assertion.json",
                "verification-record.json",
                "verification-output.json",
                "demo-summary.json",
            ):
                self.assertTrue((Path(temp) / name).is_file(), name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
