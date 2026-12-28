"""Local mock HTTP surface for bounded remote-effect tests.

Loopback only. All state lives in this process's memory; restarting the mock
erases its idempotency table and object state. Fault injection methods are for
tests and manual demos, never a model of a production provider.
"""

from __future__ import annotations

import copy
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .canonical import (
    SCHEMA_DISPATCH,
    SCHEMA_OBSERVATION,
    payload_digest,
    request_fingerprint,
    utc_iso,
)


class MockSurfaceState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.idempotency: dict[str, dict[str, Any]] = {}
        self.states: dict[tuple[str, str], dict[str, Any]] = {}
        self.key_versions: dict[tuple[str, str], int] = {}
        self.effects_history: list[dict[str, Any]] = []
        self.post_count = 0
        self.duplicate_hits = 0
        self.lookup_count = 0
        self.observer_count = 0
        self.request_log: list[dict[str, Any]] = []
        self.faults: dict[str, dict[str, Any]] = {}
        self.last_observer_body: dict[str, Any] | None = None

    def arm_fault(self, kind: str, **options: Any) -> None:
        with self.lock:
            entry = dict(options)
            if kind == "stale_post_observation":
                entry.setdefault("trigger_after_post", self.post_count + 1)
            self.faults[kind] = entry

    def _take_fault_locked(self, kind: str) -> dict[str, Any] | None:
        return self.faults.pop(kind, None)

    def _log_locked(
        self,
        method: str,
        route: str,
        path: str,
        status: int,
        **extra: Any,
    ) -> None:
        entry: dict[str, Any] = {
            "at": utc_iso(),
            "method": method,
            "route": route,
            "path": path,
            "status": status,
        }
        entry.update(extra)
        self.request_log.append(entry)

    def _write_state_locked(
        self,
        namespace: str,
        key: str,
        content_hash: str,
        *,
        action_id: str | None,
        idempotency_key: str | None,
        writer: str,
    ) -> dict[str, Any]:
        target = (namespace, key)
        seq = self.key_versions.get(target, 0) + 1
        self.key_versions[target] = seq
        anchor = "eff_" + secrets.token_hex(12)
        state = {
            "namespace": namespace,
            "key": key,
            "content_hash": content_hash,
            "sequence": seq,
            "version": f"v{seq}-{secrets.token_hex(4)}",
            "effect_id": anchor,
            "causal_anchor": anchor,
            "action_id": action_id,
            "idempotency_key": idempotency_key,
            "writer": writer,
            "committed_at": utc_iso(),
        }
        self.states[target] = state
        snapshot = copy.deepcopy(state)
        self.effects_history.append(snapshot)
        return copy.deepcopy(state)

    def concurrent_write(
        self,
        namespace: str,
        key: str,
        payload: Any,
        *,
        writer: str = "concurrent-writer",
    ) -> dict[str, Any]:
        """Write identical/different content as another actor (mock-only)."""
        if not isinstance(namespace, str) or not namespace:
            raise ValueError("namespace must be a non-empty string")
        if not isinstance(key, str) or not key:
            raise ValueError("key must be a non-empty string")
        digest = payload_digest(payload)
        with self.lock:
            return self._write_state_locked(
                namespace,
                key,
                digest,
                action_id="act_concurrent_writer_" + secrets.token_hex(4),
                idempotency_key=None,
                writer=writer,
            )

    def state_snapshot(self, namespace: str, key: str) -> dict[str, Any] | None:
        with self.lock:
            value = self.states.get((namespace, key))
            return copy.deepcopy(value) if value is not None else None


class MockRemoteHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "QATMockRemote/0.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return

    @property
    def state(self) -> MockSurfaceState:
        return self.server.state  # type: ignore[attr-defined]

    def _send_json(self, status: int, obj: Any) -> None:
        data = json.dumps(
            obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            self.wfile.flush()
        except OSError:
            pass

    def _read_json(self) -> tuple[bytes, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        raw = self.rfile.read(max(0, length))
        if not raw:
            return raw, None
        try:
            return raw, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return raw, None

    # ---- POST -----------------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/v1/effects":
            self._handle_dispatch()
        elif path == "/__mock__/concurrent-write":
            self._handle_mock_concurrent_write()
        else:
            self._send_json(404, {"ok": False, "error": "not_found"})

    def _handle_dispatch(self) -> None:
        _raw, body = self._read_json()
        state = self.state
        with state.lock:
            state.post_count += 1
            fault_503 = state._take_fault_locked("http_503")
            fault_delay = state._take_fault_locked("timeout_after_commit")
            fault_overwrite = state._take_fault_locked("overwrite_after_commit")
            if fault_503 is not None:
                status = 503
                response: dict[str, Any] = {
                    "ok": False,
                    "error": "injected_503",
                    "request_id": "req_" + secrets.token_hex(8),
                }
            else:
                status, response = state.process_dispatch_locked(
                    body, self.headers, fault_overwrite
                )
            state._log_locked(
                "POST",
                "dispatch",
                "/v1/effects",
                status,
                idempotency_key=(
                    body.get("idempotency_key") if isinstance(body, dict) else None
                ),
                action_id=body.get("action_id") if isinstance(body, dict) else None,
                error=response.get("error") if isinstance(response, dict) else None,
                deduplicated=(
                    response.get("deduplicated")
                    if isinstance(response, dict)
                    else None
                ),
            )
        if fault_delay is not None and status in (200, 201):
            time.sleep(float(fault_delay.get("delay", 0.5)))
        self._send_json(status, response)

    def _handle_mock_concurrent_write(self) -> None:
        _raw, body = self._read_json()
        if not isinstance(body, dict):
            self._send_json(400, {"ok": False, "error": "invalid_json"})
            return
        try:
            namespace = body["namespace"]
            key = body["key"]
            payload = body["payload"]
        except KeyError:
            self._send_json(
                400, {"ok": False, "error": "namespace, key, payload required"}
            )
            return
        try:
            effect = self.state.concurrent_write(
                namespace,
                key,
                payload,
                writer=str(body.get("writer", "concurrent-writer")),
            )
        except ValueError as exc:
            self._send_json(400, {"ok": False, "error": "invalid_request", "message": str(exc)})
            return
        self._send_json(201, {"ok": True, "effect": effect})

    # ---- GET ------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        if parts.path == "/observer/state":
            self._handle_observer(parts)
        elif parts.path.startswith("/v1/effects/by-key/"):
            self._handle_lookup(parts)
        else:
            self._send_json(404, {"ok": False, "error": "not_found"})

    def _handle_observer(self, parts: Any) -> None:
        query = parse_qs(parts.query, keep_blank_values=True)
        namespace = (query.get("namespace") or [""])[0]
        key = (query.get("key") or [""])[0]
        nonce = self.headers.get("X-Observer-Nonce", "")
        obs_id = self.headers.get("X-Observation-Id", "")
        observer_id = self.headers.get("X-Observer-Id", "unknown-observer")
        state = self.state
        with state.lock:
            state.observer_count += 1
            status = 200
            stale: dict[str, Any] | None = None
            pending = state.faults.get("stale_post_observation")
            if pending is not None and state.post_count >= int(
                pending.get("trigger_after_post", 1)
            ):
                stale = state._take_fault_locked("stale_post_observation")
            if stale is not None:
                mode = stale.get("mode", "cached_pre")
                if mode == "cached_pre" and state.last_observer_body is not None:
                    response = copy.deepcopy(state.last_observer_body)
                else:
                    current = copy.deepcopy(state.states.get((namespace, key)))
                    response = {
                        "schema": SCHEMA_OBSERVATION,
                        "observation_id": "obs_stale_cached",
                        "observer": observer_id,
                        "echoed_nonce": "stale-cached-nonce",
                        "observed_at": "2000-01-01T00:00:00.000Z",
                        "namespace": namespace,
                        "key": key,
                        "exists": current is not None,
                        "state": current,
                    }
                stale_used = True
            else:
                current = copy.deepcopy(state.states.get((namespace, key)))
                response = {
                    "schema": SCHEMA_OBSERVATION,
                    "observation_id": obs_id,
                    "observer": observer_id,
                    "echoed_nonce": nonce,
                    "observed_at": utc_iso(),
                    "namespace": namespace,
                    "key": key,
                    "exists": current is not None,
                    "state": current,
                }
                state.last_observer_body = copy.deepcopy(response)
                stale_used = False
            state._log_locked(
                "GET",
                "observer",
                parts.path,
                status,
                namespace=namespace,
                key=key,
                observer=observer_id,
                observation_id=obs_id,
                stale_injected=stale_used,
            )
        self._send_json(status, response)

    def _handle_lookup(self, parts: Any) -> None:
        prefix = "/v1/effects/by-key/"
        key = unquote(parts.path[len(prefix) :])
        state = self.state
        with state.lock:
            state.lookup_count += 1
            fault = state._take_fault_locked("fail_lookup")
            if fault is not None:
                status = int(fault.get("status", 503))
                response: dict[str, Any] = {
                    "ok": False,
                    "error": "injected_lookup_error",
                    "idempotency_key": key,
                }
            else:
                existing = state.idempotency.get(key)
                if existing is None:
                    status = 200
                    response = {
                        "ok": True,
                        "found": False,
                        "committed": False,
                        "idempotency_key": key,
                    }
                else:
                    status = 200
                    response = {
                        "ok": True,
                        "found": True,
                        "committed": True,
                        "idempotency_key": key,
                        "payload_digest": existing["payload_digest"],
                        "envelope_digest": existing["envelope_digest"],
                        "action_id": existing["action_id"],
                        "request_fingerprint": existing["request_fingerprint"],
                        "effect": copy.deepcopy(existing["effect"]),
                    }
            state._log_locked(
                "GET",
                "lookup",
                parts.path,
                status,
                idempotency_key=key,
                found=response.get("found"),
                error=response.get("error"),
            )
        self._send_json(status, response)


class MockRemoteHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    block_on_close = False

    def __init__(self, server_address: tuple[str, int], handler: type[BaseHTTPRequestHandler]):
        self.state = MockSurfaceState()
        super().__init__(server_address, handler)


def _extend_state_methods() -> None:
    """Attach dispatch validation/commit to state as one locked method."""

    def process_dispatch_locked(
        self: MockSurfaceState,
        body: Any,
        headers: Any,
        fault_overwrite: dict[str, Any] | None,
    ) -> tuple[int, dict[str, Any]]:
        if not isinstance(body, dict):
            return 400, {"ok": False, "error": "invalid_json"}
        if body.get("schema") != SCHEMA_DISPATCH:
            return 400, {"ok": False, "error": "invalid_schema"}
        required = (
            "action_id",
            "idempotency_key",
            "envelope_digest",
            "payload_digest",
            "payload",
            "target",
            "tenant_ref",
            "account_ref",
            "operation",
            "request_fingerprint",
        )
        for field in required:
            if field not in body:
                return 400, {
                    "ok": False,
                    "error": "missing_field",
                    "field": field,
                }
        if body.get("operation") != "object.put":
            return 400, {"ok": False, "error": "unsupported_operation"}
        target = body.get("target")
        if (
            not isinstance(target, dict)
            or set(target) != {"namespace", "key"}
            or not isinstance(target.get("namespace"), str)
            or not target["namespace"]
            or not isinstance(target.get("key"), str)
            or not target["key"]
        ):
            return 400, {"ok": False, "error": "invalid_target"}
        idem_key = body.get("idempotency_key")
        if (
            not isinstance(idem_key, str)
            or headers.get("Idempotency-Key") != idem_key
        ):
            return 400, {
                "ok": False,
                "error": "idempotency_key_header_mismatch",
                "mismatched": "idempotency_key",
            }
        if headers.get("X-QAT-Action-Id") != body.get("action_id"):
            return 400, {
                "ok": False,
                "error": "action_id_header_mismatch",
                "mismatched": "action_id",
            }
        computed = payload_digest(body["payload"])
        if computed != body.get("payload_digest"):
            return 400, {
                "ok": False,
                "error": "payload_digest_mismatch",
                "mismatched": "payload_digest",
                "stored_payload_digest": body.get("payload_digest"),
                "received_payload_digest": computed,
            }
        if headers.get("X-QAT-Payload-Digest") not in (None, computed):
            return 400, {
                "ok": False,
                "error": "payload_digest_header_mismatch",
                "mismatched": "payload_digest",
                "stored_payload_digest": headers.get("X-QAT-Payload-Digest"),
                "received_payload_digest": computed,
            }
        if headers.get("X-QAT-Envelope-Digest") not in (
            None,
            body.get("envelope_digest"),
        ):
            return 400, {
                "ok": False,
                "error": "envelope_digest_header_mismatch",
                "mismatched": "envelope_digest",
            }
        try:
            fp = request_fingerprint(
                body["tenant_ref"], body["account_ref"], target, computed
            )
        except (TypeError, KeyError):
            return 400, {"ok": False, "error": "invalid_request_fingerprint_fields"}
        if fp != body.get("request_fingerprint"):
            return 400, {
                "ok": False,
                "error": "request_fingerprint_mismatch",
                "mismatched": "request_fingerprint",
            }

        existing = self.idempotency.get(idem_key)
        if existing is not None:
            if existing["request_fingerprint"] != fp:
                if existing["payload_digest"] != computed:
                    mismatched = "payload_digest"
                else:
                    mismatched = "target_or_scope"
                return 409, {
                    "ok": False,
                    "error": "idempotency_key_payload_conflict",
                    "mismatched": mismatched,
                    "idempotency_key": idem_key,
                    "stored_payload_digest": existing["payload_digest"],
                    "received_payload_digest": computed,
                    "stored_request_fingerprint": existing["request_fingerprint"],
                    "received_request_fingerprint": fp,
                    "stored_action_id": existing["action_id"],
                    "received_action_id": body["action_id"],
                }
            self.duplicate_hits += 1
            return 200, {
                "ok": True,
                "deduplicated": True,
                "effect": copy.deepcopy(existing["effect"]),
                "proves": "attempt_only",
                "request_id": "req_" + secrets.token_hex(8),
            }

        expected_header = headers.get("X-QAT-Expected-Sequence")
        if expected_header is not None:
            try:
                expected_seq = int(expected_header)
            except ValueError:
                return 400, {"ok": False, "error": "invalid_expected_sequence"}
            current_seq = self.key_versions.get((target["namespace"], target["key"]), 0)
            if expected_seq != current_seq:
                return 412, {
                    "ok": False,
                    "error": "precondition_failed",
                    "expected_sequence": expected_seq,
                    "current_sequence": current_seq,
                    "proves": "attempt_only",
                }

        effect = self._write_state_locked(
            target["namespace"],
            target["key"],
            computed,
            action_id=body["action_id"],
            idempotency_key=idem_key,
            writer="qat-remote-effect",
        )
        original_effect = copy.deepcopy(effect)
        self.idempotency[idem_key] = {
            "payload_digest": computed,
            "request_fingerprint": fp,
            "envelope_digest": body.get("envelope_digest"),
            "action_id": body["action_id"],
            "target": copy.deepcopy(target),
            "effect": copy.deepcopy(effect),
        }
        if fault_overwrite is not None:
            use_same = bool(fault_overwrite.get("use_same_payload", True))
            override_payload = (
                body["payload"]
                if use_same
                else fault_overwrite.get("payload", {"__mock_override__": True})
            )
            override_digest = payload_digest(override_payload)
            self._write_state_locked(
                target["namespace"],
                target["key"],
                override_digest,
                action_id="act_concurrent_writer_" + secrets.token_hex(4),
                idempotency_key=None,
                writer=str(fault_overwrite.get("writer", "concurrent-writer")),
            )
        return 201, {
            "ok": True,
            "deduplicated": False,
            "effect": original_effect,
            "proves": "attempt_only",
            "request_id": "req_" + secrets.token_hex(8),
        }

    MockSurfaceState.process_dispatch_locked = process_dispatch_locked  # type: ignore[attr-defined]


_extend_state_methods()


class MockRemoteSurface:
    """In-process loopback mock server with convenience accessors for tests."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        if host not in {"127.0.0.1", "localhost"}:
            raise ValueError("mock surface binds loopback only (127.0.0.1/localhost)")
        self.host = "127.0.0.1"
        self.httpd = MockRemoteHTTPServer((self.host, int(port)), MockRemoteHandler)
        self.state = self.httpd.state
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "MockRemoteSurface":
        if self._thread is None:
            self._thread = threading.Thread(
                target=self.httpd.serve_forever,
                kwargs={"poll_interval": 0.05},
                name="qat-remote-effect-mock",
                daemon=True,
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        if self._thread is not None:
            self.httpd.shutdown()
            self._thread.join(timeout=5.0)
            self._thread = None
        self.httpd.server_close()

    def __enter__(self) -> "MockRemoteSurface":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    # ---- delegation -----------------------------------------------------
    def arm_fault(self, kind: str, **options: Any) -> None:
        self.state.arm_fault(kind, **options)

    def concurrent_write(self, namespace: str, key: str, payload: Any, **kwargs: Any) -> dict[str, Any]:
        return self.state.concurrent_write(namespace, key, payload, **kwargs)

    def state_snapshot(self, namespace: str, key: str) -> dict[str, Any] | None:
        return self.state.state_snapshot(namespace, key)

    @property
    def post_count(self) -> int:
        with self.state.lock:
            return self.state.post_count

    @property
    def effect_count(self) -> int:
        with self.state.lock:
            return len(self.state.effects_history)

    @property
    def duplicate_hits(self) -> int:
        with self.state.lock:
            return self.state.duplicate_hits

    @property
    def lookup_count(self) -> int:
        with self.state.lock:
            return self.state.lookup_count

    @property
    def observer_count(self) -> int:
        with self.state.lock:
            return self.state.observer_count

    @property
    def request_log(self) -> list[dict[str, Any]]:
        with self.state.lock:
            return copy.deepcopy(self.state.request_log)

    @property
    def effects_history(self) -> list[dict[str, Any]]:
        with self.state.lock:
            return copy.deepcopy(self.state.effects_history)


def serve_mock_cli(
    host: str = "127.0.0.1",
    port: int = 8765,
    port_file: str | None = None,
) -> int:
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("mock-server binds loopback only (use 127.0.0.1 or localhost)")
    httpd = MockRemoteHTTPServer(("127.0.0.1", int(port)), MockRemoteHandler)
    actual_port = int(httpd.server_address[1])
    if port_file:
        port_path = Path(port_file)
        if port_path.parent and not port_path.parent.exists():
            port_path.parent.mkdir(parents=True, exist_ok=True)
        data = f"{actual_port}\n".encode("ascii")
        fd = os.open(port_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
    print(
        json.dumps(
            {
                "event": "mock_server_listening",
                "host": "127.0.0.1",
                "port": actual_port,
                "base_url": f"http://127.0.0.1:{actual_port}",
                "limits": "loopback-only, in-memory mock; no external network",
            },
            ensure_ascii=True,
            sort_keys=True,
        ),
        flush=True,
    )
    try:
        httpd.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
