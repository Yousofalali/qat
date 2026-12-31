"""Canonical JSON, envelope construction, and idempotency bindings.

Canonicalization here is intentionally small and Python-stdlib specific:
UTF-8 JSON with sorted object keys and compact separators. It is not claimed
to be RFC 8785 / JCS.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

SCHEMA_ENVELOPE = "qat-remote.effect/experimental-1"
SCHEMA_DISPATCH = "qat-remote.mock-dispatch/1"
SCHEMA_OBSERVATION = "qat-remote.mock-observer/1"
SCHEMA_ACTION_STATE = "qat-remote.action-state/experimental-1"
CANONICALIZATION = "qat-stdlib-canonical-json/1"
ENVELOPE_DOMAIN = b"qat-remote.envelope.v1\n"
IDEMPOTENCY_DOMAIN = b"qat-remote.idempotency.v1\n"
FINGERPRINT_DOMAIN = b"qat-remote.request-fingerprint.v1\n"

ACTION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,80}$")
IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost"}


def utc_now() -> float:
    return datetime.now(timezone.utc).timestamp()


def utc_iso(epoch: float | None = None) -> str:
    value = utc_now() if epoch is None else float(epoch)
    return (
        datetime.fromtimestamp(value, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def parse_utc(value: Any) -> float:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("timestamp must be an RFC3339 UTC string ending in Z")
    parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    if parsed.tzinfo is None:
        raise ValueError("timestamp must carry a UTC offset")
    return parsed.timestamp()


def canonical_json(value: Any) -> bytes:
    """Serialize a JSON value deterministically enough for this fixture."""
    try:
        text = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(f"value is not canonical-JSON encodable: {exc}") from exc
    return text.encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def payload_digest(payload: Any) -> str:
    return sha256_hex(canonical_json(payload))


def validate_loopback_url(url: Any) -> str:
    """Accept only plain HTTP to a loopback host; this adapter is mock-only."""
    if not isinstance(url, str) or not url:
        raise ValueError("base_url must be a non-empty string")
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("base_url has an invalid port") from exc
    if (
        parts.scheme != "http"
        or parts.hostname not in LOOPBACK_HOSTS
        or port is None
        or parts.username is not None
        or parts.password is not None
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        raise ValueError(
            "base_url must be http://127.0.0.1:<port> or http://localhost:<port> "
            "(loopback HTTP only; no external network)"
        )
    return f"http://{parts.hostname}:{port}"


def request_fingerprint(
    tenant_ref: str,
    account_ref: str,
    target: dict[str, str],
    digest_sha256: str,
) -> str:
    body = {
        "tenant_ref": tenant_ref,
        "account_ref": account_ref,
        "surface": "mock_object",
        "operation": "object.put",
        "target": target,
        "payload_digest": digest_sha256,
    }
    return sha256_hex(FINGERPRINT_DOMAIN + canonical_json(body))


def derive_idempotency_key(
    tenant_ref: str,
    account_ref: str,
    target: dict[str, str],
    digest_sha256: str,
) -> str:
    body = {
        "tenant_ref": tenant_ref,
        "account_ref": account_ref,
        "surface": "mock_object",
        "operation": "object.put",
        "target": target,
        "payload_digest": digest_sha256,
    }
    return "idem_" + sha256_hex(IDEMPOTENCY_DOMAIN + canonical_json(body))[:40]


def _require_nonempty_str(value: Any, name: str, *, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{name} must be a non-empty string up to {max_len} characters")
    if "\x00" in value:
        raise ValueError(f"{name} must not contain NUL")
    return value


def build_envelope(request: Any) -> tuple[dict[str, Any], str]:
    """Build the immutable bounded action envelope and its digest."""
    if not isinstance(request, dict):
        raise ValueError("request must be a JSON object")
    allowed = {
        "base_url",
        "account_ref",
        "tenant_ref",
        "target",
        "payload",
        "action_id",
        "idempotency_key",
    }
    unknown = set(request) - allowed
    if unknown:
        raise ValueError(f"unknown request field(s): {', '.join(sorted(unknown))}")
    for required in ("base_url", "account_ref", "tenant_ref", "target", "payload"):
        if required not in request:
            raise ValueError(f"request is missing required field: {required}")

    base_url = validate_loopback_url(request["base_url"])
    account_ref = _require_nonempty_str(request["account_ref"], "account_ref")
    tenant_ref = _require_nonempty_str(request["tenant_ref"], "tenant_ref")

    target = request["target"]
    if not isinstance(target, dict) or set(target) != {"namespace", "key"}:
        raise ValueError("target must be an object with exactly namespace and key")
    clean_target = {
        "namespace": _require_nonempty_str(target["namespace"], "target.namespace"),
        "key": _require_nonempty_str(target["key"], "target.key", max_len=512),
    }

    payload = request["payload"]
    payload_bytes = canonical_json(payload)
    p_digest = sha256_hex(payload_bytes)

    action_id = request.get("action_id")
    if action_id is None:
        action_id = "act_" + secrets.token_hex(16)
    elif not isinstance(action_id, str) or not ACTION_ID_RE.fullmatch(action_id):
        raise ValueError(
            "action_id must match [A-Za-z0-9._-]{8,80} (safe path component)"
        )

    idem = request.get("idempotency_key")
    if idem is None:
        idem = derive_idempotency_key(tenant_ref, account_ref, clean_target, p_digest)
    elif not isinstance(idem, str) or not IDEMPOTENCY_KEY_RE.fullmatch(idem):
        raise ValueError("idempotency_key must match [A-Za-z0-9._:-]{8,128}")

    envelope: dict[str, Any] = {
        "schema": SCHEMA_ENVELOPE,
        "action_id": action_id,
        "surface": "mock_object",
        "operation": "object.put",
        "origin": {
            "initiator": "qat-remote-effect-cli",
            "service_origin": base_url,
        },
        "context": {
            "tenant_ref": tenant_ref,
            "account_ref": account_ref,
        },
        "target": clean_target,
        "payload": {
            "mode": "plain_digest",
            "algorithm": "sha-256",
            "canonicalization": CANONICALIZATION,
            "media_type": "application/json",
            "digest_sha256": p_digest,
            "size_bytes": len(payload_bytes),
        },
        "idempotency_key": idem,
        "expected_postcondition": {
            "type": "mock_object.content_matches",
            "version": "1",
            "params": {
                "namespace": clean_target["namespace"],
                "key": clean_target["key"],
                "expected_content_digest": p_digest,
                "requires_causal_anchor": True,
            },
            "must_be_false_before": True,
        },
    }
    envelope_digest = sha256_hex(ENVELOPE_DOMAIN + canonical_json(envelope))
    return envelope, envelope_digest


def envelope_fingerprint(envelope: dict[str, Any]) -> str:
    return request_fingerprint(
        envelope["context"]["tenant_ref"],
        envelope["context"]["account_ref"],
        envelope["target"],
        envelope["payload"]["digest_sha256"],
    )


def build_dispatch_body(action_snapshot: dict[str, Any]) -> dict[str, Any]:
    envelope = action_snapshot["envelope"]
    return {
        "schema": SCHEMA_DISPATCH,
        "action_id": envelope["action_id"],
        "idempotency_key": envelope["idempotency_key"],
        "envelope_digest": action_snapshot["envelope_digest"],
        "payload_digest": envelope["payload"]["digest_sha256"],
        "payload": action_snapshot["payload"],
        "target": envelope["target"],
        "tenant_ref": envelope["context"]["tenant_ref"],
        "account_ref": envelope["context"]["account_ref"],
        "operation": envelope["operation"],
        "request_fingerprint": envelope_fingerprint(envelope),
    }


def build_dispatch_headers(
    action_snapshot: dict[str, Any], expected_sequence: int
) -> dict[str, str]:
    envelope = action_snapshot["envelope"]
    return {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Idempotency-Key": envelope["idempotency_key"],
        "X-QAT-Action-Id": envelope["action_id"],
        "X-QAT-Envelope-Digest": action_snapshot["envelope_digest"],
        "X-QAT-Payload-Digest": envelope["payload"]["digest_sha256"],
        "X-QAT-Expected-Sequence": str(int(expected_sequence)),
    }
