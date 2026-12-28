"""Localhost experimental WebAuthn registration / QAT-approval RP server.

Python standard library only. Serves the demo page and JSON endpoints, issues
one-time registration challenges, validates registrations, writes a
``qat-approval.credential-registry/1`` registry, and prepares assertion JSON
for verification by the compiled ``qat approve registry-verify`` CLI.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import webauthn_rp as wrp
from webauthn_rp import (
    ATTESTATION_UNSUPPORTED_NOTE,
    CeremonyError,
    QAT_CREDENTIAL_REGISTRY_SCHEMA,
    QAT_REGISTRY_ENTRY_KEYS,
    approval_digest_to_challenge,
    assertion_client_data,
    build_registry_entry,
    b64url_decode,
    challenge_to_approval_digest,
    normalize_qat_assertion,
    parse_client_data_json,
    peek_registration_challenge,
    registry_document,
    strict_json_loads,
    verify_registration_response,
)

TOOL_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOL_DIR.parents[1]
DEFAULT_DATA_DIR = TOOL_DIR / "work" / "demo"
DEFAULT_PORT = 8788
STATIC_DIR = TOOL_DIR / "static"


@dataclass(frozen=True)
class RpConfig:
    data_dir: Path
    origin: str = f"http://localhost:{DEFAULT_PORT}"
    rp_id: str = "localhost"
    rp_name: str = "QAT Local WebAuthn RP"
    approver_id: str = "local:demo-approver"
    approver_role: str = "local-approver"
    audience: str = "mcp://payments.example"
    allowed_operations: tuple[str, ...] = ("*",)
    validity_days: int = 30
    challenge_ttl_seconds: int = 300
    assertion_ttl_seconds: int = 300
    qat_exe: str | None = None
    qat_timeout_seconds: int = 60

    def __post_init__(self) -> None:
        object.__setattr__(self, "data_dir", Path(self.data_dir).expanduser().resolve())
        origin = self.origin[:-1] if self.origin.endswith("/") else self.origin
        object.__setattr__(self, "origin", origin)
        parsed = urlsplit(origin)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("origin must use http or https")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("origin must not contain credentials")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("origin must be a bare scheme://host[:port] origin")
        if not parsed.hostname:
            raise ValueError("origin must contain a hostname")
        if parsed.hostname != self.rp_id:
            raise ValueError("rp_id must equal the origin hostname for this local prototype")
        object.__setattr__(self, "allowed_operations", tuple(self.allowed_operations))
        if not self.allowed_operations:
            raise ValueError("allowed_operations must not be empty")
        if not (1 <= self.validity_days <= 3650):
            raise ValueError("validity_days must be 1..3650")
        if not (30 <= self.challenge_ttl_seconds <= 3600):
            raise ValueError("challenge_ttl_seconds must be 30..3600")
        if not (30 <= self.assertion_ttl_seconds <= 3600):
            raise ValueError("assertion_ttl_seconds must be 30..3600")
        if not (1 <= self.qat_timeout_seconds <= 600):
            raise ValueError("qat_timeout_seconds must be 1..600")
        if self.qat_exe is not None and not Path(self.qat_exe).is_file():
            object.__setattr__(self, "qat_exe", None)


def resolve_qat_exe(explicit: str | None = None) -> str | None:
    """Locate qat.exe: explicit path, repo debug/release binary, then PATH."""
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        return str(path.resolve()) if path.is_file() else None
    candidates = [
        REPO_ROOT / "target" / "debug" / "qat.exe",
        REPO_ROOT / "target" / "release" / "qat.exe",
        REPO_ROOT / "target" / "debug" / "qat",
        REPO_ROOT / "target" / "release" / "qat",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate.resolve())
    found = shutil.which("qat")
    return str(Path(found).resolve()) if found else None


def _origin_port(origin: str) -> int:
    parsed = urlsplit(origin)
    if parsed.port is not None:
        return parsed.port
    return 443 if parsed.scheme == "https" else 80


def atomic_write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(value, handle, indent=2, ensure_ascii=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class RegistryStore:
    """Thread-safe local registry.json + registration-evidence sidecars."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.registry_path = self.data_dir / "registry.json"
        self.registrations_dir = self.data_dir / "registrations"
        self.lock = threading.RLock()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.registrations_dir.mkdir(parents=True, exist_ok=True)

    def load(self) -> dict[str, Any]:
        with self.lock:
            if not self.registry_path.exists():
                return registry_document()
            try:
                raw = self.registry_path.read_text(encoding="utf-8")
                doc = strict_json_loads(raw)
            except (OSError, CeremonyError) as exc:
                raise CeremonyError(
                    "registry_corrupt",
                    f"cannot read registry.json: {exc}",
                    http_status=500,
                ) from exc
            if (
                not isinstance(doc, dict)
                or set(doc.keys()) != {"schema", "credentials"}
                or doc.get("schema") != QAT_CREDENTIAL_REGISTRY_SCHEMA
                or not isinstance(doc.get("credentials"), list)
            ):
                raise CeremonyError(
                    "registry_corrupt",
                    "registry.json does not match qat-approval.credential-registry/1",
                    http_status=500,
                )
            for entry in doc["credentials"]:
                if not isinstance(entry, dict) or set(entry.keys()) != set(QAT_REGISTRY_ENTRY_KEYS):
                    raise CeremonyError(
                        "registry_corrupt",
                        "registry.json contains an entry with unexpected fields",
                        http_status=500,
                    )
            return doc

    def add(self, entry: dict[str, Any], evidence: dict[str, Any]) -> Path:
        with self.lock:
            doc = self.load()
            if any(
                existing["credential_id_b64url"] == entry["credential_id_b64url"]
                for existing in doc["credentials"]
            ):
                raise CeremonyError(
                    "credential_already_registered",
                    "a credential with this credential ID is already registered",
                    http_status=409,
                )
            doc["credentials"].append(entry)
            credential_hash = hashlib.sha256(
                entry["credential_id_b64url"].encode("ascii")
            ).hexdigest()
            sidecar_path = self.registrations_dir / f"{credential_hash}.json"
            record = {
                "schema": "qat-webauthn-rp.registration-record/1",
                "status": "experimental-prototype",
                "evidence": evidence,
                "registry_entry": entry,
            }
            atomic_write_json(sidecar_path, record)
            atomic_write_json(self.registry_path, doc)
            return sidecar_path


class ChallengeStore:
    """In-memory one-time challenge/assertion-intent store for the local server."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._registrations: dict[str, dict[str, Any]] = {}
        self._assertions: dict[str, dict[str, Any]] = {}

    def _cleanup(self, now_mono: float) -> None:
        self._registrations = {
            key: value
            for key, value in self._registrations.items()
            if value["expires_mono"] > now_mono
        }
        self._assertions = {
            key: value
            for key, value in self._assertions.items()
            if value["expires_mono"] > now_mono
        }

    def issue_registration(self, ttl_seconds: int) -> str:
        with self._lock:
            now_mono = time.monotonic()
            self._cleanup(now_mono)
            while True:
                challenge = secrets.token_urlsafe(32)
                if challenge not in self._registrations:
                    break
            self._registrations[challenge] = {
                "purpose": "registration",
                "expires_mono": now_mono + ttl_seconds,
            }
            return challenge

    def consume_registration(self, challenge: str) -> None:
        if not isinstance(challenge, str) or not challenge:
            raise CeremonyError("challenge_invalid", "registration challenge is missing")
        with self._lock:
            now_mono = time.monotonic()
            self._cleanup(now_mono)
            record = self._registrations.pop(challenge, None)
            if record is None:
                raise CeremonyError(
                    "challenge_invalid_or_replayed",
                    "registration challenge is unknown, expired, or already consumed",
                )
            if record["purpose"] != "registration" or record["expires_mono"] <= now_mono:
                raise CeremonyError(
                    "challenge_invalid_or_replayed",
                    "registration challenge is invalid or expired",
                )

    def put_assertion(self, challenge: str, intent: dict[str, Any], ttl_seconds: int) -> None:
        with self._lock:
            now_mono = time.monotonic()
            self._cleanup(now_mono)
            self._assertions[challenge] = {
                "purpose": "assertion",
                "expires_mono": now_mono + ttl_seconds,
                **intent,
            }

    def consume_assertion(self, challenge: str, *, origin: str, rp_id: str) -> dict[str, Any]:
        if not isinstance(challenge, str) or not challenge:
            raise CeremonyError("challenge_invalid", "assertion challenge is missing")
        with self._lock:
            now_mono = time.monotonic()
            self._cleanup(now_mono)
            record = self._assertions.pop(challenge, None)
            if record is None:
                raise CeremonyError(
                    "assertion_intent_missing_or_replayed",
                    "assertion challenge was not issued by this server, expired, or was already consumed",
                    http_status=409,
                )
            if record["purpose"] != "assertion" or record["expires_mono"] <= now_mono:
                raise CeremonyError(
                    "assertion_intent_missing_or_replayed",
                    "assertion intent is invalid or expired",
                    http_status=409,
                )
            if record["origin"] != origin or record["rp_id"] != rp_id:
                raise CeremonyError(
                    "assertion_intent_mismatch",
                    "assertion intent does not match the configured origin or RP ID",
                    http_status=409,
                )
            return record


class RpHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], config: RpConfig) -> None:
        super().__init__(server_address, RpHandler)
        self.config = config
        self.registry_store = RegistryStore(config.data_dir)
        self.challenges = ChallengeStore()
        self.static_dir = STATIC_DIR
        self.quiet = False


class RpHandler(BaseHTTPRequestHandler):
    server_version = "QatWebAuthnRp/0.1"
    protocol_version = "HTTP/1.1"
    server: RpHTTPServer

    def log_message(self, fmt: str, *args: Any) -> None:
        if not self.server.quiet:
            sys.stderr.write(
                f"[{time.strftime('%H:%M:%S')}] {self.address_string()} {fmt % args}\n"
            )

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        body = (json.dumps(payload, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_error_json(
        self,
        status: int,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        error: dict[str, Any] = {"code": code, "message": message}
        if details:
            error["details"] = details
        self._send_json(status, {"ok": False, "error": error})

    def _check_local_host(self) -> bool:
        host_header = self.headers.get("Host", "")
        hostname = None
        try:
            hostname = urlsplit("//" + host_header).hostname
        except ValueError:
            hostname = None
        if hostname not in {"localhost", "127.0.0.1", "::1"}:
            self._send_error_json(
                403,
                "host_not_allowed",
                "this local prototype only accepts localhost Host headers",
            )
            return False
        return True

    def _check_post_origin(self) -> bool:
        origin_header = self.headers.get("Origin")
        if origin_header is not None and origin_header.rstrip("/") != self.server.config.origin:
            self._send_error_json(
                403,
                "origin_header_rejected",
                "request Origin header does not match the configured WebAuthn origin",
            )
            return False
        return True

    def _read_json(self, *, required: bool = True) -> dict[str, Any]:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            length = 0
        else:
            try:
                length = int(length_header)
            except ValueError as exc:
                raise CeremonyError("invalid_content_length", "invalid Content-Length header") from exc
            if length < 0:
                raise CeremonyError("invalid_content_length", "negative Content-Length header")
        if length > 1_000_000:
            raise CeremonyError(
                "request_too_large",
                "JSON request body exceeds the 1,000,000 byte limit",
                http_status=413,
            )
        raw = self.rfile.read(length) if length else b""
        if not raw:
            if required:
                raise CeremonyError("empty_body", "request body must be a JSON object")
            return {}
        try:
            value = strict_json_loads(raw)
        except CeremonyError as exc:
            raise CeremonyError("invalid_json", exc.message) from exc
        if not isinstance(value, dict):
            raise CeremonyError("invalid_json", "request body must be a JSON object")
        return value

    def _load_demo_context(self, *, required: bool) -> dict[str, Any] | None:
        path = self.server.config.data_dir / "demo-context.json"
        if not path.exists():
            if required:
                raise CeremonyError(
                    "demo_context_missing",
                    "demo-context.json is not prepared; run `python demo_cli.py prepare` first",
                    http_status=404,
                )
            return None
        raw = path.read_text(encoding="utf-8")
        try:
            value = strict_json_loads(raw)
        except CeremonyError as exc:
            raise CeremonyError(
                "demo_context_corrupt",
                f"demo-context.json is invalid: {exc}",
                http_status=500,
            ) from exc
        if not isinstance(value, dict):
            raise CeremonyError(
                "demo_context_corrupt",
                "demo-context.json must be a JSON object",
                http_status=500,
            )
        return value

    def _serve_static(self, path: str) -> None:
        mapping = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/index.html": ("index.html", "text/html; charset=utf-8"),
            "/app.js": ("app.js", "application/javascript; charset=utf-8"),
            "/style.css": ("style.css", "text/css; charset=utf-8"),
        }
        if path == "/favicon.ico":
            self._send_bytes(204, b"", "image/x-icon")
            return
        target = mapping.get(path)
        if target is None:
            self._send_error_json(404, "not_found", "resource not found")
            return
        filename, content_type = target
        file_path = self.server.static_dir / filename
        if not file_path.is_file():
            self._send_error_json(404, "not_found", f"static file {filename} is missing")
            return
        csp = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self' data:; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'"
        )
        self._send_bytes(
            200,
            file_path.read_bytes(),
            content_type,
            {"Content-Security-Policy": csp, "X-Frame-Options": "DENY"},
        )

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_local_host():
            return
        path = urlsplit(self.path).path
        try:
            if path == "/api/health":
                cfg = self.server.config
                qat_available = bool(cfg.qat_exe and Path(cfg.qat_exe).is_file())
                self._send_json(
                    200,
                    {
                        "schema": wrp.PROTOCOL_SCHEMA,
                        "status": "experimental-prototype",
                        "ok": True,
                        "origin": cfg.origin,
                        "rp_id": cfg.rp_id,
                        "data_dir": str(cfg.data_dir),
                        "qat_exe": cfg.qat_exe,
                        "qat_available": qat_available,
                        "attestation_verification": "unsupported",
                        "attestation_note": ATTESTATION_UNSUPPORTED_NOTE,
                    },
                )
                return
            if path == "/api/registry":
                doc = self.server.registry_store.load()
                self._send_json(
                    200,
                    {
                        "schema": doc["schema"],
                        "credentials": doc["credentials"],
                        "registration_count": len(doc["credentials"]),
                    },
                )
                return
            if path == "/api/demo-context":
                context = self._load_demo_context(required=True)
                self._send_json(200, context)
                return
            self._serve_static(path)
        except CeremonyError as exc:
            self._send_error_json(exc.http_status, exc.code, exc.message, exc.details)
        except Exception:
            traceback.print_exc()
            self._send_error_json(500, "internal_error", "unexpected server error")

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_local_host() or not self._check_post_origin():
            return
        path = urlsplit(self.path).path
        try:
            if path == "/api/register/options":
                self._read_json(required=False)
                self._handle_register_options()
                return
            if path == "/api/register/verify":
                self._handle_register_verify()
                return
            if path == "/api/assertion/options":
                self._handle_assertion_options()
                return
            if path == "/api/assertion/finish":
                self._handle_assertion_finish()
                return
            self._send_error_json(404, "not_found", "endpoint not found")
        except CeremonyError as exc:
            self._send_error_json(exc.http_status, exc.code, exc.message, exc.details)
        except Exception:
            traceback.print_exc()
            self._send_error_json(500, "internal_error", "unexpected server error")

    def _handle_register_options(self) -> None:
        cfg = self.server.config
        registry = self.server.registry_store.load()
        challenge = self.server.challenges.issue_registration(cfg.challenge_ttl_seconds)
        user_handle = hashlib.sha256(
            f"qat-webauthn-rp:user:{cfg.approver_id}".encode("utf-8")
        ).digest()[:16]
        options = {
            "challenge": challenge,
            "rp": {"name": cfg.rp_name, "id": cfg.rp_id},
            "user": {
                "id": wrp.b64url_encode(user_handle),
                "name": cfg.approver_id,
                "displayName": "QAT Local Approver",
            },
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "timeout": cfg.challenge_ttl_seconds * 1000,
            "attestation": "none",
            "authenticatorSelection": {
                "residentKey": "preferred",
                "requireResidentKey": False,
                "userVerification": "required",
            },
            "excludeCredentials": [
                {"type": "public-key", "id": entry["credential_id_b64url"]}
                for entry in registry["credentials"]
            ],
        }
        self._send_json(200, options)

    def _handle_register_verify(self) -> None:
        cfg = self.server.config
        body = self._read_json(required=True)
        credential = body.get("credential", body)
        challenge = peek_registration_challenge(credential)
        self.server.challenges.consume_registration(challenge)
        evidence = verify_registration_response(
            credential,
            expected_challenge=challenge,
            expected_origin=cfg.origin,
            expected_rp_id=cfg.rp_id,
        )
        entry = build_registry_entry(
            evidence,
            approver_id=cfg.approver_id,
            approver_role=cfg.approver_role,
            audience=cfg.audience,
            allowed_operations=cfg.allowed_operations,
            validity_seconds=cfg.validity_days * 86400,
        )
        sidecar_path = self.server.registry_store.add(entry, evidence)
        self._send_json(
            200,
            {
                "ok": True,
                "schema": "qat-webauthn-rp.registration-result/1",
                "status": "experimental-prototype",
                "credential_id_b64url": entry["credential_id_b64url"],
                "registry_entry": entry,
                "registration_evidence": evidence,
                "registration_record_path": str(sidecar_path),
                "attestation_verified": False,
                "attestation_verification": "unsupported",
                "warning": ATTESTATION_UNSUPPORTED_NOTE,
            },
        )

    def _handle_assertion_options(self) -> None:
        cfg = self.server.config
        body = self._read_json(required=False)
        approval_digest = body.get("approval_digest")
        if approval_digest is None:
            context = self._load_demo_context(required=False)
            if context is not None:
                approval_digest = context.get("approval_digest")
        if approval_digest is None:
            raise CeremonyError(
                "approval_digest_required",
                "provide approval_digest or prepare demo-context.json with `python demo_cli.py prepare`",
            )
        challenge = approval_digest_to_challenge(approval_digest)
        registry = self.server.registry_store.load()
        active_entries = [
            entry for entry in registry["credentials"] if entry.get("status") == "active"
        ]
        if not active_entries:
            raise CeremonyError(
                "no_registered_credentials",
                "register a credential before requesting an assertion",
                http_status=409,
            )
        allow_credentials = [
            {"type": "public-key", "id": entry["credential_id_b64url"]}
            for entry in active_entries
        ]
        intent = {
            "approval_digest": approval_digest,
            "allowed_credential_ids": [entry["credential_id_b64url"] for entry in active_entries],
            "origin": cfg.origin,
            "rp_id": cfg.rp_id,
        }
        self.server.challenges.put_assertion(
            challenge, intent, cfg.assertion_ttl_seconds
        )
        self._send_json(
            200,
            {
                "challenge": challenge,
                "rpId": cfg.rp_id,
                "allowCredentials": allow_credentials,
                "timeout": cfg.assertion_ttl_seconds * 1000,
                "userVerification": "required",
                "approval_digest": approval_digest,
                "note": "The challenge is base64url(raw32(approval_digest)); freshness comes from the QAT envelope single-use id.",
            },
        )

    def _handle_assertion_finish(self) -> None:
        cfg = self.server.config
        body = self._read_json(required=True)
        if "assertion" not in body:
            raise CeremonyError("assertion_missing", "request must include an assertion object")
        assertion = normalize_qat_assertion(body["assertion"])
        verify_with_qat = body.get("verify_with_qat", True)
        if not isinstance(verify_with_qat, bool):
            raise CeremonyError("invalid_request", "verify_with_qat must be boolean")
        client_raw, client_data_raw = assertion_client_data(assertion)
        challenge = client_data_raw.get("challenge")
        if not isinstance(challenge, str) or not challenge:
            raise CeremonyError("challenge_invalid", "assertion clientDataJSON has no challenge")
        intent = self.server.challenges.consume_assertion(
            challenge, origin=cfg.origin, rp_id=cfg.rp_id
        )
        expected_challenge = approval_digest_to_challenge(intent["approval_digest"])
        parse_client_data_json(
            client_raw,
            expected_type="webauthn.get",
            expected_challenge=expected_challenge,
            expected_origin=cfg.origin,
        )
        credential_id = assertion["credential_id_b64url"]
        registry = self.server.registry_store.load()
        matching = [
            entry
            for entry in registry["credentials"]
            if entry["credential_id_b64url"] == credential_id
        ]
        if not matching or matching[0].get("status") != "active":
            raise CeremonyError(
                "unknown_or_inactive_credential",
                "assertion credential ID is not an active registry credential",
                http_status=403,
            )
        if credential_id not in intent["allowed_credential_ids"]:
            raise CeremonyError(
                "credential_not_allowed",
                "assertion credential was not offered by the assertion options",
                http_status=403,
            )

        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        assertion_path = cfg.data_dir / "assertion.json"
        assertions_dir = cfg.data_dir / "assertions"
        assertions_dir.mkdir(parents=True, exist_ok=True)
        timestamp = int(time.time() * 1000)
        challenge_tag = hashlib.sha256(challenge.encode("ascii")).hexdigest()[:8]
        snapshot_path = assertions_dir / f"assertion-{timestamp}-{challenge_tag}.json"
        atomic_write_json(assertion_path, assertion)
        atomic_write_json(snapshot_path, assertion)

        qat_result = self._run_qat_verification(
            assertion_path=assertion_path,
            approval_digest=intent["approval_digest"],
            enabled=verify_with_qat,
        )
        self._send_json(
            200,
            {
                "ok": True,
                "saved": True,
                "assertion_path": str(assertion_path),
                "assertion_snapshot_path": str(snapshot_path),
                "assertion": assertion,
                "approval_digest": intent["approval_digest"],
                "attestation_verified": False,
                "qat": qat_result,
            },
        )

    def _run_qat_verification(
        self,
        *,
        assertion_path: Path,
        approval_digest: str,
        enabled: bool,
    ) -> dict[str, Any]:
        cfg = self.server.config
        if not enabled:
            return {"attempted": False, "ok": False, "reason": "disabled by verify_with_qat=false"}
        if not cfg.qat_exe or not Path(cfg.qat_exe).is_file():
            return {
                "attempted": False,
                "ok": False,
                "reason": "qat executable not found; pass --qat-exe or build target/debug/qat.exe",
            }
        envelope_path = cfg.data_dir / "envelope.json"
        if not envelope_path.is_file():
            return {
                "attempted": False,
                "ok": False,
                "reason": "envelope.json not found in data dir; run `python demo_cli.py prepare`",
            }
        context = self._load_demo_context(required=False)
        if context is None:
            return {
                "attempted": False,
                "ok": False,
                "reason": "demo-context.json not found in data dir; run `python demo_cli.py prepare`",
            }
        if context.get("approval_digest") != approval_digest:
            return {
                "attempted": False,
                "ok": False,
                "reason": "prepared envelope approval_digest does not match this assertion",
            }
        state_dir = cfg.data_dir / "qat-state"
        receipt_path = cfg.data_dir / "verification-record.json"
        output_path = cfg.data_dir / "verification-output.json"
        for stale_path in (receipt_path, output_path):
            if stale_path.exists():
                stale_path.unlink()
        command = [
            cfg.qat_exe,
            "approve",
            "registry-verify",
            "--registry",
            str(self.server.registry_store.registry_path),
            "--state-dir",
            str(state_dir),
            "--envelope",
            str(envelope_path),
            "--assertion",
            str(assertion_path),
            "--audience",
            cfg.audience,
            "--rp-id",
            cfg.rp_id,
            "--origin",
            cfg.origin,
            "--require-role",
            cfg.approver_role,
            "--update-registry",
            "--receipt-out",
            str(receipt_path),
            "--json",
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=cfg.qat_timeout_seconds,
                cwd=str(REPO_ROOT),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return {
                "attempted": True,
                "ok": False,
                "exit_code": None,
                "error": f"qat command timed out after {cfg.qat_timeout_seconds}s",
                "stdout": exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
                "stderr": exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""),
            }
        except OSError as exc:
            return {
                "attempted": True,
                "ok": False,
                "exit_code": None,
                "error": f"could not execute qat: {exc}",
            }
        parsed_record: dict[str, Any] | None = None
        stdout_text = completed.stdout.strip()
        if completed.returncode == 0 and stdout_text:
            try:
                candidate = json.loads(stdout_text)
                if isinstance(candidate, dict):
                    parsed_record = candidate
            except json.JSONDecodeError:
                parsed_record = None
        output_record = {
            "schema": "qat-webauthn-rp.qat-verification-output/1",
            "status": "experimental-prototype",
            "exit_code": completed.returncode,
            "ok": completed.returncode == 0,
            "command": command,
            "stdout": stdout_text,
            "stderr": completed.stderr.strip(),
            "record": parsed_record,
        }
        atomic_write_json(output_path, output_record)
        return {
            "attempted": True,
            "ok": completed.returncode == 0,
            "exit_code": completed.returncode,
            "record": parsed_record,
            "stdout": stdout_text,
            "stderr": completed.stderr.strip(),
            "receipt_path": str(receipt_path) if receipt_path.exists() else None,
            "output_path": str(output_path),
        }


def make_server(
    config: RpConfig,
    *,
    port: int | None = None,
    host: str = "127.0.0.1",
    quiet: bool = False,
) -> RpHTTPServer:
    """Create a bound loopback server. ``port=0`` derives origin from the bound port."""
    parsed = urlsplit(config.origin)
    if port is None:
        port = _origin_port(config.origin)
    if port == 0:
        httpd = RpHTTPServer((host, 0), config)
        actual_port = httpd.server_address[1]
        scheme = parsed.scheme
        hostname = parsed.hostname or "localhost"
        actual_origin = f"{scheme}://{hostname}:{actual_port}"
        httpd.config = replace(config, origin=actual_origin)
    else:
        if _origin_port(config.origin) != port:
            raise ValueError(
                f"--port {port} does not match origin {config.origin!r}; "
                "update --origin so browser origin and RP configuration agree"
            )
        httpd = RpHTTPServer((host, port), config)
    httpd.quiet = quiet
    return httpd


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Experimental localhost WebAuthn RP + QAT registry-format adapter "
            "(attestation statements are NOT verified)."
        )
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help=(
            f"loopback port (default: {DEFAULT_PORT}, or the next free localhost port "
            f"if {DEFAULT_PORT} is unavailable and --port/--origin are omitted)"
        ),
    )
    parser.add_argument(
        "--origin",
        default=None,
        help="exact browser origin (default: http://localhost:<port>)",
    )
    parser.add_argument("--rp-id", default=None, help="WebAuthn RP ID (default: origin hostname)")
    parser.add_argument("--rp-name", default="QAT Local WebAuthn RP")
    parser.add_argument(
        "--data-dir",
        default=str(DEFAULT_DATA_DIR),
        help="directory for registry.json, envelope.json, assertion.json (default: work/demo)",
    )
    parser.add_argument("--approver-id", default="local:demo-approver")
    parser.add_argument("--approver-role", default="local-approver")
    parser.add_argument("--audience", default="mcp://payments.example")
    parser.add_argument(
        "--allowed-operation",
        action="append",
        default=None,
        help="allowed_operations entry; repeatable (default: '*')",
    )
    parser.add_argument("--validity-days", type=int, default=30)
    parser.add_argument(
        "--qat-exe",
        default=None,
        help="path to qat executable (default: auto-discover target/debug/qat.exe or qat on PATH)",
    )
    parser.add_argument("--qat-timeout", type=int, default=60)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.port is not None and not (1 <= args.port <= 65535):
        parser.error("--port must be 1..65535")
    if args.qat_exe is not None:
        resolved = resolve_qat_exe(args.qat_exe)
        if resolved is None:
            parser.error(f"--qat-exe not found: {args.qat_exe}")
    else:
        resolved = resolve_qat_exe()

    def build_config(origin: str, rp_id: str) -> RpConfig:
        return RpConfig(
            data_dir=Path(args.data_dir),
            origin=origin,
            rp_id=rp_id,
            rp_name=args.rp_name,
            approver_id=args.approver_id,
            approver_role=args.approver_role,
            audience=args.audience,
            allowed_operations=tuple(args.allowed_operation or ["*"]),
            validity_days=args.validity_days,
            challenge_ttl_seconds=300,
            assertion_ttl_seconds=300,
            qat_exe=resolved,
            qat_timeout_seconds=args.qat_timeout,
        )

    fallback_note: str | None = None
    if args.port is not None or args.origin is not None:
        if args.origin is not None:
            origin = args.origin
            parsed_origin = urlsplit(origin)
            rp_id = args.rp_id or parsed_origin.hostname or "localhost"
            try:
                origin_port = _origin_port(origin)
            except ValueError as exc:
                parser.error(f"invalid --origin: {exc}")
            if args.port is not None and origin_port != args.port:
                parser.error(
                    f"--origin port ({origin_port}) must match --port ({args.port}); "
                    f"pass both consistently (for example --port {DEFAULT_PORT} "
                    f"--origin http://localhost:{DEFAULT_PORT})"
                )
            if args.port is None:
                if not (1 <= origin_port <= 65535):
                    parser.error("--origin port must be 1..65535")
                bind_port = origin_port
            else:
                bind_port = args.port
        else:
            bind_port = args.port
            origin = f"http://localhost:{bind_port}"
            rp_id = args.rp_id or "localhost"
        try:
            config = build_config(origin, rp_id)
            httpd = make_server(config, port=bind_port)
        except ValueError as exc:
            parser.error(str(exc))
        except OSError as exc:
            parser.error(f"cannot bind 127.0.0.1:{bind_port}: {exc}")
    else:
        rp_id = args.rp_id or "localhost"
        httpd = None
        config = None
        for candidate_port in range(DEFAULT_PORT, DEFAULT_PORT + 20):
            candidate_origin = f"http://localhost:{candidate_port}"
            try:
                candidate_config = build_config(candidate_origin, rp_id)
                candidate_httpd = make_server(candidate_config, port=candidate_port)
            except ValueError as exc:
                parser.error(str(exc))
            except OSError:
                continue
            config = candidate_config
            httpd = candidate_httpd
            if candidate_port != DEFAULT_PORT:
                fallback_note = (
                    f"Port {DEFAULT_PORT} was unavailable; using {candidate_port}."
                )
            break
        if httpd is None or config is None:
            parser.error(
                f"could not bind a free localhost port in range "
                f"{DEFAULT_PORT}..{DEFAULT_PORT + 19}"
            )
        context_path = config.data_dir / "demo-context.json"
        if fallback_note and context_path.is_file():
            try:
                context = strict_json_loads(context_path.read_text(encoding="utf-8"))
                if isinstance(context, dict):
                    context["origin"] = config.origin
                    context["rp_id"] = config.rp_id
                    atomic_write_json(context_path, context)
            except (OSError, CeremonyError):
                pass

    print("QAT local WebAuthn RP (experimental prototype)")
    if fallback_note:
        print(f"Note            : {fallback_note}")
    print(f"Open in browser : {config.origin}")
    print(f"RP ID           : {config.rp_id}")
    print(f"Data directory  : {config.data_dir}")
    print(f"QAT executable  : {config.qat_exe or 'NOT FOUND (assertion save only)'}")
    print(f"Registry        : {httpd.registry_store.registry_path}")
    print("WARNING         : attestation signatures/trust chains are NOT verified.")
    print("Press Ctrl+C to stop.")
    try:
        httpd.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nstopping...")
    finally:
        httpd.shutdown()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
