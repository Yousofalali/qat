"""Synthetic ES256 authenticator used by tests and the local demo CLI.

This is not a WebAuthn-certified authenticator and makes no attestation claim.
It generates deterministic-shape ``none``-format registration responses and
valid ES256 ``webauthn.get`` assertions so the stdlib RP server and the real
compiled QAT CLI can be exercised without browser automation or third-party
Python packages.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any

import cbor_codec
import p256_math

FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_AT = 0x40
FLAG_ED = 0x80


def b64url_encode(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class SyntheticAuthenticator:
    def __init__(
        self,
        *,
        rp_id: str,
        origin: str,
        credential_id: bytes | None = None,
        keypair: p256_math.KeyPair | None = None,
        aaguid: bytes | None = None,
    ) -> None:
        self.rp_id = rp_id
        self.origin = origin
        self.credential_id = credential_id or (b"qat-demo-cred-" + secrets.token_bytes(16))
        if not (1 <= len(self.credential_id) <= 1023):
            raise ValueError("credential id must be 1..1023 bytes")
        self.keypair = keypair or p256_math.KeyPair.generate()
        self.aaguid = aaguid or bytes(16)
        if len(self.aaguid) != 16:
            raise ValueError("aaguid must be 16 bytes")
        self.sign_count = 0

    def credential_id_b64url(self) -> str:
        return b64url_encode(self.credential_id)

    def cose_public_key(self) -> dict[int, Any]:
        return {
            1: 2,  # kty: EC2
            3: -7,  # alg: ES256
            -1: 1,  # crv: P-256
            -2: self.keypair.x_bytes(),
            -3: self.keypair.y_bytes(),
        }

    def _rp_hash(self) -> bytes:
        return hashlib.sha256(self.rp_id.encode("utf-8")).digest()

    def registration_credential(
        self,
        options: dict[str, Any],
        *,
        origin: str | None = None,
        rp_id: str | None = None,
        flags: int | None = None,
        sign_count: int = 0,
        fmt: str = "none",
        att_stmt: dict[Any, Any] | None = None,
        extensions: dict[Any, Any] | None = None,
        cose_key: dict[Any, Any] | None = None,
        credential_id: bytes | None = None,
    ) -> dict[str, Any]:
        rp = rp_id or self.rp_id
        client_origin = origin or self.origin
        cred_id = self.credential_id if credential_id is None else credential_id
        client_data = {
            "type": "webauthn.create",
            "challenge": options["challenge"],
            "origin": client_origin,
            "crossOrigin": False,
        }
        client_raw = json.dumps(client_data, separators=(",", ":")).encode("utf-8")
        effective_flags = FLAG_UP | FLAG_UV | FLAG_AT if flags is None else flags
        if extensions is not None:
            effective_flags |= FLAG_ED
        auth_data = (
            hashlib.sha256(rp.encode("utf-8")).digest()
            + bytes([effective_flags])
            + sign_count.to_bytes(4, "big")
            + self.aaguid
            + len(cred_id).to_bytes(2, "big")
            + cred_id
            + cbor_codec.dumps(self.cose_public_key() if cose_key is None else cose_key)
        )
        if extensions is not None:
            auth_data += cbor_codec.dumps(extensions)
        attestation_object = cbor_codec.dumps(
            {
                "fmt": fmt,
                "attStmt": {} if att_stmt is None else att_stmt,
                "authData": auth_data,
            }
        )
        cred_id_b64 = b64url_encode(cred_id)
        return {
            "id": cred_id_b64,
            "rawId": cred_id_b64,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": b64url_encode(client_raw),
                "attestationObject": b64url_encode(attestation_object),
                "transports": ["internal"],
            },
        }

    def assertion_payload(
        self,
        options: dict[str, Any],
        *,
        origin: str | None = None,
        rp_id: str | None = None,
        flags: int | None = None,
        sign_count: int | None = None,
    ) -> dict[str, str]:
        """Return the exact four-field JSON shape accepted by QAT registry-verify."""
        rp = rp_id or self.rp_id
        client_origin = origin or self.origin
        self.sign_count = self.sign_count + 1 if sign_count is None else sign_count
        client_data = {
            "type": "webauthn.get",
            "challenge": options["challenge"],
            "origin": client_origin,
            "crossOrigin": False,
        }
        client_raw = json.dumps(client_data, separators=(",", ":")).encode("utf-8")
        effective_flags = FLAG_UP | FLAG_UV if flags is None else flags
        auth_data = (
            hashlib.sha256(rp.encode("utf-8")).digest()
            + bytes([effective_flags])
            + self.sign_count.to_bytes(4, "big")
        )
        signature = p256_math.sign_sha256(
            auth_data + hashlib.sha256(client_raw).digest(),
            self.keypair.d,
        )
        return {
            "credential_id_b64url": self.credential_id_b64url(),
            "client_data_json_b64url": b64url_encode(client_raw),
            "authenticator_data_b64url": b64url_encode(auth_data),
            "signature_b64url": b64url_encode(signature),
        }
