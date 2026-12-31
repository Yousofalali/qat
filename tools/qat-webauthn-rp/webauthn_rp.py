"""Experimental WebAuthn registration parsing and QAT registry shaping.

Scope is intentionally narrow:

* Parse a browser registration response (``navigator.credentials.create``).
* Verify clientDataJSON challenge/type/origin/crossOrigin.
* Parse ``attestationObject`` CBOR and ``authenticatorData``.
* Verify the RP ID hash, UP, UV and AT flags, and exact credential-id equality.
* Extract an ES256 (COSE alg -7, P-256) public key and validate the point.
* Shape a ``qat-approval.credential-registry/1`` entry.

Attestation statement signatures and trust chains are **not** verified. Every
parsed registration is marked ``attestation_verified: false`` and
``attestation_verification: "unsupported"``. Assertion signature verification
is delegated to the compiled ``qat approve registry-verify`` CLI.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import uuid
from typing import Any

import cbor_codec
from p256_math import is_on_curve

QAT_CREDENTIAL_REGISTRY_SCHEMA = "qat-approval.credential-registry/1"
ACTION_ENVELOPE_SCHEMA = "qat-approval.action-envelope/1"
REGISTRATION_EVIDENCE_SCHEMA = "qat-webauthn-rp.registration-evidence/1"
PROTOCOL_SCHEMA = "qat-webauthn-rp.experimental/1"

FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_AT = 0x40
FLAG_ED = 0x80

MAX_ENCODED_CREDENTIAL_ID = 1368  # 1023 raw bytes -> 1364 unpadded chars
MAX_ENCODED_CLIENT_DATA = 8192
MAX_ENCODED_AUTH_DATA = 16384
MAX_ENCODED_SIGNATURE = 1024
MAX_CLIENT_DATA_BYTES = 6144
MAX_ATTESTATION_OBJECT_BYTES = cbor_codec.MAX_CBOR_BYTES
MAX_CREDENTIAL_ID_BYTES = 1023

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_APPROVAL_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

ATTESTATION_UNSUPPORTED_NOTE = (
    "Attestation statement signatures and trust chains are NOT verified. "
    "This prototype parses fmt/attStmt only as opaque CBOR and validates "
    "authenticatorData RP ID hash, UP/UV flags, credential ID, and the COSE "
    "ES256 public key. Registration acceptance does not establish "
    "authenticator trustworthiness or WebAuthn conformance."
)

QAT_REGISTRY_ENTRY_KEYS = (
    "credential_id_b64url",
    "approver_id",
    "approver_role",
    "algorithm",
    "public_key_hex",
    "allowed_audiences",
    "allowed_rp_ids",
    "allowed_origins",
    "allowed_operations",
    "allowed_side_effect_classes",
    "not_before_unix",
    "not_after_unix",
    "status",
    "last_sign_count",
)

QAT_ASSERTION_KEYS = (
    "credential_id_b64url",
    "client_data_json_b64url",
    "authenticator_data_b64url",
    "signature_b64url",
)


class CeremonyError(Exception):
    """Fail-closed ceremony or input validation error."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        http_status: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            payload["details"] = self.details
        return payload


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(field: str, value: Any, max_chars: int) -> bytes:
    """Decode canonical unpadded base64url, rejecting non-canonical encodings."""
    if not isinstance(value, str) or not value:
        raise CeremonyError(
            "malformed_field",
            f"{field} must be a non-empty unpadded base64url string",
            details={"field": field},
        )
    if len(value) > max_chars or len(value) % 4 == 1 or not _B64URL_RE.fullmatch(value):
        raise CeremonyError(
            "invalid_base64url",
            f"{field} is not canonical unpadded base64url within the size limit",
            details={"field": field, "max_chars": max_chars},
        )
    padded = value + ("=" * ((-len(value)) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:  # pragma: no cover - regex/padding makes this defensive
        raise CeremonyError(
            "invalid_base64url",
            f"{field} is not valid base64url",
            details={"field": field},
        ) from exc
    if b64url_encode(raw) != value:
        raise CeremonyError(
            "invalid_base64url",
            f"{field} is not canonical base64url",
            details={"field": field},
        )
    return raw


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant not allowed: {value}")


def strict_json_loads(raw: bytes | str) -> Any:
    try:
        text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
        if not isinstance(text, str):
            raise ValueError("JSON input must be UTF-8 bytes or text")
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise CeremonyError("invalid_json", f"invalid JSON: {exc}") from exc


def parse_client_data_json(
    raw: bytes,
    *,
    expected_type: str,
    expected_challenge: str,
    expected_origin: str,
) -> dict[str, Any]:
    """Validate the required clientDataJSON fields accepted by QAT.

    WebAuthn clients may add other top-level fields (for example Chrome's
    ``other_keys_can_be_added_here`` marker), so extra fields are ignored while
    the four security-relevant fields must be present and exact.
    """
    if len(raw) > MAX_CLIENT_DATA_BYTES:
        raise CeremonyError("client_data_too_large", "clientDataJSON exceeds size limit")
    data = strict_json_loads(raw)
    if not isinstance(data, dict):
        raise CeremonyError("invalid_client_data", "clientDataJSON must be a JSON object")
    expected_keys = {"type", "challenge", "origin", "crossOrigin"}
    missing = sorted(expected_keys - set(data.keys()))
    if missing:
        raise CeremonyError(
            "invalid_client_data_fields",
            "clientDataJSON must contain type, challenge, origin, and crossOrigin",
            details={"missing_keys": missing, "keys": sorted(data.keys())},
        )
    if not isinstance(data["type"], str):
        raise CeremonyError("invalid_client_data", "clientDataJSON.type must be a string")
    if data["type"] != expected_type:
        raise CeremonyError(
            "client_data_type_mismatch",
            f"clientDataJSON.type must be {expected_type!r}",
            details={"expected": expected_type, "observed": data["type"]},
        )
    if not isinstance(data["challenge"], str):
        raise CeremonyError("invalid_client_data", "clientDataJSON.challenge must be a string")
    if not hmac.compare_digest(data["challenge"], expected_challenge):
        raise CeremonyError(
            "challenge_mismatch",
            "clientDataJSON.challenge does not match the expected challenge",
        )
    if not isinstance(data["origin"], str):
        raise CeremonyError("invalid_client_data", "clientDataJSON.origin must be a string")
    if data["origin"] != expected_origin:
        raise CeremonyError(
            "origin_mismatch",
            "clientDataJSON.origin does not exactly match the configured origin",
            details={"expected": expected_origin, "observed": data["origin"]},
        )
    if data["crossOrigin"] is not False:
        raise CeremonyError(
            "cross_origin_rejected",
            "clientDataJSON.crossOrigin must be boolean false",
        )
    return data


def parse_cose_es256_key(value: Any) -> dict[str, Any]:
    """Validate a COSE EC2 P-256 ES256 key map and return extraction details."""
    if not isinstance(value, dict):
        raise CeremonyError("cose_key_malformed", "credentialPublicKey must be a COSE key map")
    required = (1, 3, -1, -2, -3)
    missing = [label for label in required if label not in value]
    if missing:
        raise CeremonyError(
            "cose_key_malformed",
            "COSE key is missing required EC2 parameters",
            details={"missing_labels": missing},
        )
    kty, alg, crv = value[1], value[3], value[-1]
    x_raw, y_raw = value[-2], value[-3]
    if any(isinstance(item, bool) or not isinstance(item, int) for item in (kty, alg, crv)):
        raise CeremonyError("cose_key_malformed", "COSE kty/alg/crv must be integers")
    if kty != 2:
        raise CeremonyError(
            "unsupported_cose_key_type",
            "COSE key type must be EC2 (2)",
            details={"kty": kty},
        )
    if alg != -7:
        raise CeremonyError(
            "unsupported_cose_algorithm",
            "only ES256 (COSE alg -7) is supported by this prototype",
            details={"alg": alg},
        )
    if crv != 1:
        raise CeremonyError(
            "unsupported_cose_curve",
            "only P-256 (COSE crv 1) is supported by this prototype",
            details={"crv": crv},
        )
    if not isinstance(x_raw, bytes) or not isinstance(y_raw, bytes):
        raise CeremonyError("cose_key_malformed", "COSE x and y must be byte strings")
    if len(x_raw) != 32 or len(y_raw) != 32:
        raise CeremonyError(
            "cose_key_malformed",
            "P-256 x and y coordinates must each be exactly 32 bytes",
            details={"x_len": len(x_raw), "y_len": len(y_raw)},
        )
    x = int.from_bytes(x_raw, "big")
    y = int.from_bytes(y_raw, "big")
    if not is_on_curve(x, y):
        raise CeremonyError(
            "cose_key_not_on_curve",
            "COSE public key point is not on NIST P-256",
        )
    sec1 = b"\x04" + x_raw + y_raw
    return {
        "public_key_sec1": sec1,
        "public_key_hex": sec1.hex(),
        "algorithm": "ES256",
        "cose_alg": -7,
        "cose_kty": 2,
        "cose_crv": 1,
        "x_hex": x_raw.hex(),
        "y_hex": y_raw.hex(),
    }


def parse_registration_auth_data(
    auth_data: bytes,
    expected_rp_id: str,
    *,
    require_user_presence: bool = True,
    require_user_verification: bool = True,
) -> dict[str, Any]:
    """Parse attested credential data and validate registration flags/fields."""
    if not isinstance(auth_data, bytes):
        raise CeremonyError("auth_data_malformed", "authData must be a byte string")
    if len(auth_data) < 37:
        raise CeremonyError("auth_data_too_short", "authenticatorData is shorter than 37 bytes")
    if len(auth_data) > MAX_ENCODED_AUTH_DATA:
        raise CeremonyError("auth_data_too_large", "authenticatorData exceeds size limit")
    rp_id_hash = auth_data[:32]
    expected_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(rp_id_hash, expected_hash):
        raise CeremonyError(
            "rp_id_mismatch",
            "authenticatorData RP ID hash does not match SHA-256(expected rp_id)",
        )
    flags = auth_data[32]
    up = bool(flags & FLAG_UP)
    uv = bool(flags & FLAG_UV)
    at = bool(flags & FLAG_AT)
    ed = bool(flags & FLAG_ED)
    if require_user_presence and not up:
        raise CeremonyError("user_present_missing", "user-present (UP) flag is not set")
    if require_user_verification and not uv:
        raise CeremonyError(
            "user_verified_missing",
            "user-verified (UV) flag is not set while userVerification is required",
        )
    if not at:
        raise CeremonyError(
            "attested_credential_data_missing",
            "attested credential data (AT) flag is not set in a registration response",
        )
    sign_count = int.from_bytes(auth_data[33:37], "big")
    pos = 37
    if pos + 18 > len(auth_data):
        raise CeremonyError("auth_data_truncated", "authenticatorData is missing AAGUID/credential ID")
    aaguid = auth_data[pos : pos + 16]
    pos += 16
    cred_id_len = int.from_bytes(auth_data[pos : pos + 2], "big")
    pos += 2
    if cred_id_len < 1 or cred_id_len > MAX_CREDENTIAL_ID_BYTES:
        raise CeremonyError(
            "credential_id_length_invalid",
            "credential ID length must be 1..1023 bytes",
            details={"length": cred_id_len},
        )
    if pos + cred_id_len > len(auth_data):
        raise CeremonyError("auth_data_truncated", "credential ID extends past authenticatorData")
    credential_id = auth_data[pos : pos + cred_id_len]
    pos += cred_id_len
    try:
        cose_value, pos = cbor_codec.decode_from(auth_data, pos)
    except cbor_codec.CBORError as exc:
        raise CeremonyError(
            "cose_key_cbor_invalid",
            f"credentialPublicKey CBOR is invalid: {exc}",
        ) from exc
    key = parse_cose_es256_key(cose_value)
    extensions_present = ed
    if ed:
        if pos >= len(auth_data):
            raise CeremonyError(
                "extensions_missing",
                "ED flag is set but authenticatorData has no extension CBOR",
            )
        try:
            extension_map, pos = cbor_codec.decode_from(auth_data, pos)
        except cbor_codec.CBORError as exc:
            raise CeremonyError(
                "extensions_cbor_invalid",
                f"authenticatorData extensions CBOR is invalid: {exc}",
            ) from exc
        if not isinstance(extension_map, dict):
            raise CeremonyError(
                "extensions_cbor_invalid",
                "authenticatorData extensions must be a CBOR map",
            )
    if pos != len(auth_data):
        raise CeremonyError(
            "auth_data_trailing_bytes",
            "unexpected trailing bytes after attested credential data",
            details={"trailing": len(auth_data) - pos},
        )
    return {
        "rp_id_hash_verified": True,
        "flags_raw": flags,
        "user_present": up,
        "user_verified": uv,
        "attested_credential_data": at,
        "extensions_present": extensions_present,
        "extensions_verified": False,
        "sign_count": sign_count,
        "aaguid": str(uuid.UUID(bytes=aaguid)),
        "credential_id": credential_id,
        "public_key": key,
    }


def peek_registration_challenge(credential: Any) -> str:
    """Extract clientDataJSON.challenge before consuming the issued challenge."""
    if not isinstance(credential, dict):
        raise CeremonyError("malformed_credential", "registration credential must be an object")
    response = credential.get("response")
    if not isinstance(response, dict):
        raise CeremonyError("malformed_credential", "credential.response must be an object")
    client_raw = b64url_decode(
        "response.clientDataJSON",
        response.get("clientDataJSON"),
        MAX_ENCODED_CLIENT_DATA,
    )
    data = strict_json_loads(client_raw)
    if not isinstance(data, dict) or not isinstance(data.get("challenge"), str):
        raise CeremonyError("invalid_client_data", "clientDataJSON must contain a string challenge")
    challenge = data["challenge"]
    if not challenge or len(challenge) > 512:
        raise CeremonyError("invalid_client_data", "clientDataJSON.challenge has invalid length")
    return challenge


def verify_registration_response(
    credential: Any,
    *,
    expected_challenge: str,
    expected_origin: str,
    expected_rp_id: str,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Parse and validate a registration response; never trusts attestation."""
    if not isinstance(credential, dict):
        raise CeremonyError("malformed_credential", "registration credential must be an object")
    if credential.get("type") != "public-key":
        raise CeremonyError("credential_type_invalid", "credential.type must be 'public-key'")
    raw_id = credential.get("rawId")
    credential_label = credential.get("id")
    if not isinstance(raw_id, str) or not isinstance(credential_label, str):
        raise CeremonyError("malformed_credential", "credential.id and rawId must be strings")
    credential_id = b64url_decode("rawId", raw_id, MAX_ENCODED_CREDENTIAL_ID)
    if credential_label != raw_id:
        raise CeremonyError(
            "credential_id_mismatch",
            "credential.id must equal credential.rawId",
        )
    response = credential.get("response")
    if not isinstance(response, dict):
        raise CeremonyError("malformed_credential", "credential.response must be an object")
    client_raw = b64url_decode(
        "response.clientDataJSON",
        response.get("clientDataJSON"),
        MAX_ENCODED_CLIENT_DATA,
    )
    attestation_raw = b64url_decode(
        "response.attestationObject",
        response.get("attestationObject"),
        (MAX_ATTESTATION_OBJECT_BYTES * 4 // 3) + 8,
    )
    if len(attestation_raw) > MAX_ATTESTATION_OBJECT_BYTES:
        raise CeremonyError("attestation_object_too_large", "attestationObject exceeds size limit")
    client = parse_client_data_json(
        client_raw,
        expected_type="webauthn.create",
        expected_challenge=expected_challenge,
        expected_origin=expected_origin,
    )
    try:
        attestation = cbor_codec.loads(attestation_raw, max_bytes=MAX_ATTESTATION_OBJECT_BYTES)
    except cbor_codec.CBORError as exc:
        raise CeremonyError(
            "attestation_object_cbor_invalid",
            f"attestationObject CBOR is invalid: {exc}",
        ) from exc
    if not isinstance(attestation, dict):
        raise CeremonyError("attestation_object_malformed", "attestationObject must be a CBOR map")
    if set(attestation.keys()) != {"fmt", "attStmt", "authData"}:
        raise CeremonyError(
            "attestation_object_malformed",
            "attestationObject must contain exactly fmt, attStmt, and authData",
            details={"keys": sorted(str(key) for key in attestation.keys())},
        )
    fmt = attestation["fmt"]
    att_stmt = attestation["attStmt"]
    auth_data = attestation["authData"]
    if not isinstance(fmt, str) or not (1 <= len(fmt) <= 64):
        raise CeremonyError("attestation_format_invalid", "attestation fmt must be a short string")
    if not isinstance(att_stmt, dict):
        raise CeremonyError("attestation_statement_invalid", "attStmt must be a CBOR map")
    if not isinstance(auth_data, bytes):
        raise CeremonyError("auth_data_malformed", "authData must be a CBOR byte string")
    parsed = parse_registration_auth_data(
        auth_data,
        expected_rp_id,
        require_user_presence=True,
        require_user_verification=True,
    )
    if not hmac.compare_digest(parsed["credential_id"], credential_id):
        raise CeremonyError(
            "credential_id_mismatch",
            "credential.rawId does not match the credential ID in authenticatorData",
        )
    try:
        att_stmt_hash = hashlib.sha256(cbor_codec.dumps(att_stmt)).hexdigest()
    except cbor_codec.CBORError:
        # Decoding already bounded the data; this is defensive for exotic maps.
        att_stmt_hash = hashlib.sha256(repr(att_stmt).encode("utf-8")).hexdigest()
    transports = response.get("transports")
    clean_transports: list[str] | None = None
    if transports is not None:
        if (
            not isinstance(transports, list)
            or len(transports) > 16
            or any(not isinstance(item, str) or len(item) > 32 for item in transports)
        ):
            raise CeremonyError(
                "transports_invalid",
                "response.transports must be a short list of strings when present",
            )
        clean_transports = list(transports)
    key = parsed["public_key"]
    timestamp = int(time.time()) if now_unix is None else int(now_unix)
    return {
        "schema": REGISTRATION_EVIDENCE_SCHEMA,
        "status": "experimental-prototype",
        "verified_at_unix": timestamp,
        "rp_id": expected_rp_id,
        "rp_id_hash_verified": True,
        "origin": expected_origin,
        "origin_verified": True,
        "client_data_type": client["type"],
        "cross_origin": False,
        "user_verification_required": True,
        "flags_raw": parsed["flags_raw"],
        "user_present": parsed["user_present"],
        "user_verified": parsed["user_verified"],
        "attested_credential_data": True,
        "extensions_present": parsed["extensions_present"],
        "extensions_verified": False,
        "sign_count": parsed["sign_count"],
        "aaguid": parsed["aaguid"],
        "credential_id_b64url": raw_id,
        "credential_id_hex": credential_id.hex(),
        "algorithm": key["algorithm"],
        "cose_alg": key["cose_alg"],
        "cose_kty": key["cose_kty"],
        "cose_crv": key["cose_crv"],
        "public_key_hex": key["public_key_hex"],
        "public_key_sec1_hex": key["public_key_hex"],
        "public_key_x_hex": key["x_hex"],
        "public_key_y_hex": key["y_hex"],
        "transports": clean_transports,
        "attestation_format": fmt,
        "attestation_statement_present": bool(att_stmt),
        "attestation_statement_cbor_sha256": f"sha256:{att_stmt_hash}",
        "attestation_verified": False,
        "attestation_verification": "unsupported",
        "attestation_note": ATTESTATION_UNSUPPORTED_NOTE,
    }


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def build_registry_entry(
    evidence: dict[str, Any],
    *,
    approver_id: str,
    approver_role: str,
    audience: str,
    allowed_operations: list[str] | tuple[str, ...],
    validity_seconds: int = 30 * 86400,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Build an exact, no-extra-fields QAT credential-registry entry."""
    if evidence.get("algorithm") != "ES256":
        raise CeremonyError("unsupported_algorithm", "only ES256 can be registered")
    public_key_hex = evidence.get("public_key_hex")
    if not isinstance(public_key_hex, str) or not re.fullmatch(r"04[0-9a-f]{128}", public_key_hex):
        raise CeremonyError("cose_key_malformed", "evidence has no valid ES256 public key")
    for field_name, value in (
        ("approver_id", approver_id),
        ("approver_role", approver_role),
        ("audience", audience),
    ):
        if not isinstance(value, str) or not (1 <= len(value) <= 512):
            raise CeremonyError("invalid_configuration", f"{field_name} must be 1..512 characters")
    operations = list(allowed_operations)
    if not operations or any(not isinstance(item, str) or not (1 <= len(item) <= 512) for item in operations):
        raise CeremonyError("invalid_configuration", "allowed_operations must be a non-empty string list")
    if not _is_int(validity_seconds) or not (60 <= validity_seconds <= 10 * 365 * 86400):
        raise CeremonyError("invalid_configuration", "validity_seconds is out of range")
    now = int(time.time()) if now_unix is None else int(now_unix)
    entry = {
        "credential_id_b64url": evidence["credential_id_b64url"],
        "approver_id": approver_id,
        "approver_role": approver_role,
        "algorithm": "ES256",
        "public_key_hex": public_key_hex,
        "allowed_audiences": [audience],
        "allowed_rp_ids": [evidence["rp_id"]],
        "allowed_origins": [evidence["origin"]],
        "allowed_operations": operations,
        "allowed_side_effect_classes": ["read_only", "reversible", "irreversible"],
        "not_before_unix": now - 60,
        "not_after_unix": now + validity_seconds,
        "status": "active",
        "last_sign_count": 0,
    }
    if tuple(entry.keys()) != QAT_REGISTRY_ENTRY_KEYS:
        raise AssertionError("registry entry shape drifted")
    return entry


def registry_document(entries: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "schema": QAT_CREDENTIAL_REGISTRY_SCHEMA,
        "credentials": list(entries or []),
    }


def approval_digest_to_challenge(approval_digest: Any) -> str:
    """Convert QAT's ``sha256:<hex>`` digest into the WebAuthn challenge string."""
    if not isinstance(approval_digest, str) or not _APPROVAL_DIGEST_RE.fullmatch(approval_digest):
        raise CeremonyError(
            "invalid_approval_digest",
            "approval_digest must be 'sha256:' followed by 64 lowercase hex characters",
        )
    raw = bytes.fromhex(approval_digest[len("sha256:") :])
    return b64url_encode(raw)


def challenge_to_approval_digest(challenge: Any) -> str:
    if not isinstance(challenge, str):
        raise CeremonyError("challenge_mismatch", "challenge must be a string")
    raw = b64url_decode("challenge", challenge, 64)
    if len(raw) != 32:
        raise CeremonyError("challenge_mismatch", "challenge must decode to exactly 32 bytes")
    return f"sha256:{raw.hex()}"


def normalize_qat_assertion(value: Any) -> dict[str, str]:
    """Validate the exact assertion JSON shape expected by qat registry-verify."""
    if not isinstance(value, dict):
        raise CeremonyError("assertion_malformed", "assertion must be a JSON object")
    if set(value.keys()) != set(QAT_ASSERTION_KEYS):
        raise CeremonyError(
            "assertion_fields_invalid",
            "assertion must contain exactly credential_id_b64url, client_data_json_b64url, "
            "authenticator_data_b64url, and signature_b64url",
            details={"keys": sorted(value.keys())},
        )
    limits = {
        "credential_id_b64url": MAX_ENCODED_CREDENTIAL_ID,
        "client_data_json_b64url": MAX_ENCODED_CLIENT_DATA,
        "authenticator_data_b64url": MAX_ENCODED_AUTH_DATA,
        "signature_b64url": MAX_ENCODED_SIGNATURE,
    }
    normalized: dict[str, str] = {}
    for key in QAT_ASSERTION_KEYS:
        b64url_decode(key, value[key], limits[key])
        normalized[key] = value[key]
    return normalized


def assertion_client_data(payload: dict[str, str]) -> tuple[bytes, dict[str, Any]]:
    raw = b64url_decode(
        "client_data_json_b64url",
        payload["client_data_json_b64url"],
        MAX_ENCODED_CLIENT_DATA,
    )
    data = strict_json_loads(raw)
    if not isinstance(data, dict):
        raise CeremonyError("invalid_client_data", "clientDataJSON must be a JSON object")
    return raw, data
