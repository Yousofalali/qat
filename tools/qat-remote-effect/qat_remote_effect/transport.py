"""Loopback-only HTTP transport (stdlib http.client) and error types."""

from __future__ import annotations

import http.client
import json
import socket
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from .canonical import validate_loopback_url


class TransportError(Exception):
    def __init__(self, kind: str, message: str = ""):
        super().__init__(message or kind)
        self.kind = kind


class TransportTimeout(TransportError):
    def __init__(self, message: str = "HTTP request timed out"):
        super().__init__("timeout", message)


@dataclass
class TransportResponse:
    status: int
    reason: str
    headers: dict[str, str]
    body: bytes
    received_at: float

    def json_or_none(self) -> Any:
        if not self.body:
            return None
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None


class HttpTransport:
    """Each method opens a fresh connection.

    In particular, ``observe`` is a separate GET and connection rather than
    reusing the dispatch POST connection.
    """

    def __init__(self, base_url: str, timeout: float = 2.0):
        self.base_url = validate_loopback_url(base_url)
        parts = urlsplit(self.base_url)
        self.host = parts.hostname or "127.0.0.1"
        self.port = int(parts.port or 80)
        self.timeout = float(timeout)
        if self.timeout <= 0:
            raise ValueError("timeout must be > 0")

    def _request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> TransportResponse:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            data = response.read()
            response_headers = {k.lower(): v for k, v in response.getheaders()}
            return TransportResponse(
                status=int(response.status),
                reason=str(response.reason),
                headers=response_headers,
                body=data,
                received_at=time.time(),
            )
        except (TimeoutError, socket.timeout) as exc:
            raise TransportTimeout() from exc
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError("connection", f"{type(exc).__name__}: {exc}") from exc
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def post_effect(self, headers: dict[str, str], body: bytes) -> TransportResponse:
        return self._request("POST", "/v1/effects", headers=headers, body=body)

    def lookup_by_key(self, idempotency_key: str) -> TransportResponse:
        encoded = quote(idempotency_key, safe="")
        return self._request(
            "GET",
            f"/v1/effects/by-key/{encoded}",
            headers={"Accept": "application/json"},
        )

    def observe(
        self,
        namespace: str,
        key: str,
        *,
        nonce: str,
        observation_id: str,
        observer_id: str = "qat-independent-observer",
    ) -> TransportResponse:
        query = urlencode({"namespace": namespace, "key": key})
        return self._request(
            "GET",
            f"/observer/state?{query}",
            headers={
                "Accept": "application/json",
                "X-Observer-Id": observer_id,
                "X-Observer-Nonce": nonce,
                "X-Observation-Id": observation_id,
            },
        )
