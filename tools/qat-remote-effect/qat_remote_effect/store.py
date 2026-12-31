"""Durable local state: hash-chained ledger, action snapshots, approvals, bindings.

Single-mediator, single-process storage. Writes use fsync + atomic replace;
the ledger is append-only and hash-chained so accidental or naive tampering is
detected when the store is reopened. This is not a multi-writer database and
it is not a signed external log.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .canonical import (
    ACTION_ID_RE,
    ENVELOPE_DOMAIN,
    SCHEMA_ACTION_STATE,
    build_envelope,
    canonical_json,
    envelope_fingerprint,
    payload_digest,
    sha256_hex,
    utc_iso,
)

LEDGER_DOMAIN = b"qat-remote.ledger.v1\n"
APPROVAL_SCHEMA = "qat-remote.approval/experimental-1"
BINDINGS_SCHEMA = "qat-remote.idempotency-bindings/experimental-1"

_STORE_LOCKS: dict[str, threading.RLock] = {}
_STORE_LOCKS_GUARD = threading.Lock()


def _lock_for_root(root: Path) -> threading.RLock:
    key = str(root)
    with _STORE_LOCKS_GUARD:
        lock = _STORE_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _STORE_LOCKS[key] = lock
        return lock


class RemoteEffectError(Exception):
    code = "remote_effect_error"
    exit_code = 2

    def __init__(self, message: str = "", **details: Any):
        super().__init__(message or self.code)
        self.message = message or self.code
        self._details = details

    def details(self) -> dict[str, Any]:
        out = {"error": self.code, "message": self.message}
        out.update(self._details)
        return out


class StoreError(RemoteEffectError):
    code = "store_error"
    exit_code = 4


class StoreIntegrityError(StoreError):
    code = "store_integrity_error"


class ActionNotFound(StoreError):
    code = "action_not_found"

    def __init__(self, action_id: str):
        super().__init__(f"action not found: {action_id}", action_id=action_id)


class ActionExists(StoreError):
    code = "action_already_exists"

    def __init__(self, action_id: str):
        super().__init__(f"action already exists: {action_id}", action_id=action_id)


class IdempotencyKeyConflict(RemoteEffectError):
    code = "idempotency_key_payload_conflict"
    exit_code = 3

    def __init__(
        self,
        key: str,
        *,
        mismatched: str = "payload_digest",
        stored_payload_digest: str | None = None,
        received_payload_digest: str | None = None,
        stored_fingerprint: str | None = None,
        received_fingerprint: str | None = None,
        source: str = "local",
        message: str | None = None,
    ):
        self.key = key
        self.mismatched = mismatched
        self.stored_payload_digest = stored_payload_digest
        self.received_payload_digest = received_payload_digest
        self.stored_fingerprint = stored_fingerprint
        self.received_fingerprint = received_fingerprint
        self.source = source
        msg = message or (
            f"idempotency key {key} is already bound to a different "
            f"{mismatched} ({source})"
        )
        super().__init__(
            msg,
            idempotency_key=key,
            mismatched=mismatched,
            stored_payload_digest=stored_payload_digest,
            received_payload_digest=received_payload_digest,
            stored_request_fingerprint=stored_fingerprint,
            received_request_fingerprint=received_fingerprint,
            source=source,
        )


class ApprovalError(RemoteEffectError):
    code = "approval_rejected"
    exit_code = 4

    def __init__(self, reason: str, message: str | None = None, **details: Any):
        self.reason = reason
        all_details = {"reason": reason}
        all_details.update(details)
        super().__init__(message or f"approval rejected: {reason}", **all_details)


class ReconcileRequired(RemoteEffectError):
    code = "reconcile_required"
    exit_code = 5

    def __init__(self, message: str, **details: Any):
        super().__init__(message, **details)


class StateTransitionError(RemoteEffectError):
    code = "invalid_state_transition"
    exit_code = 4


def _atomic_write_json(path: Path, value: Any) -> None:
    data = (
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        + "\n"
    ).encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
    )
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _event_hash(
    seq: int,
    at: str,
    action_id: str,
    event_type: str,
    data: dict[str, Any],
    prev_hash: str,
) -> str:
    body = {
        "seq": seq,
        "at": at,
        "action_id": action_id,
        "type": event_type,
        "data": data,
        "prev_hash": prev_hash,
    }
    return sha256_hex(LEDGER_DOMAIN + canonical_json(body))


class DurableStore:
    def __init__(self, root: str | os.PathLike[str]):
        self.root = Path(root).resolve()
        self.actions_dir = self.root / "actions"
        self.approvals_dir = self.root / "approvals"
        self.ledger_path = self.root / "ledger.jsonl"
        self.bindings_path = self.root / "idempotency.json"
        self.root.mkdir(parents=True, exist_ok=True)
        self.actions_dir.mkdir(parents=True, exist_ok=True)
        self.approvals_dir.mkdir(parents=True, exist_ok=True)
        # Store instances for the same directory in this process share a lock,
        # so crash-recovery tests opening a second adapter do not race appends.
        self._lock = _lock_for_root(self.root)
        self._events: list[dict[str, Any]] = []
        self._seq = 0
        self._last_hash = "genesis"
        self._load_ledger()

    # ---- ledger ---------------------------------------------------------
    def _load_ledger(self) -> None:
        self._events = []
        self._seq = 0
        self._last_hash = "genesis"
        if not self.ledger_path.exists():
            return
        raw = self.ledger_path.read_bytes()
        if not raw:
            return
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StoreIntegrityError("ledger is not valid UTF-8") from exc
        for line_no, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                raise StoreIntegrityError(f"ledger contains blank line at {line_no}")
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise StoreIntegrityError(
                    f"ledger line {line_no} is not valid JSON"
                ) from exc
            expected_keys = {
                "seq",
                "at",
                "action_id",
                "type",
                "data",
                "prev_hash",
                "hash",
            }
            if not isinstance(event, dict) or set(event) != expected_keys:
                raise StoreIntegrityError(
                    f"ledger line {line_no} has an unexpected shape"
                )
            if event["seq"] != self._seq + 1:
                raise StoreIntegrityError(
                    f"ledger sequence discontinuity at line {line_no}"
                )
            if event["prev_hash"] != self._last_hash:
                raise StoreIntegrityError(
                    f"ledger prev_hash mismatch at line {line_no}"
                )
            computed = _event_hash(
                event["seq"],
                event["at"],
                event["action_id"],
                event["type"],
                event["data"],
                event["prev_hash"],
            )
            if computed != event["hash"]:
                raise StoreIntegrityError(f"ledger hash mismatch at line {line_no}")
            self._events.append(event)
            self._seq = event["seq"]
            self._last_hash = event["hash"]

    def append_event(
        self, action_id: str, event_type: str, data: dict[str, Any]
    ) -> dict[str, Any]:
        with self._lock:
            # Refresh seq/last_hash from disk so another adapter instance on
            # this state directory (e.g. crash recovery) cannot fork the chain.
            self._load_ledger()
            seq = self._seq + 1
            at = utc_iso()
            prev_hash = self._last_hash
            digest = _event_hash(seq, at, action_id, event_type, data, prev_hash)
            event = {
                "seq": seq,
                "at": at,
                "action_id": action_id,
                "type": event_type,
                "data": data,
                "prev_hash": prev_hash,
                "hash": digest,
            }
            line = canonical_json(event) + b"\n"
            fd = os.open(
                self.ledger_path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                0o600,
            )
            try:
                view = memoryview(line)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            self._events.append(event)
            self._seq = seq
            self._last_hash = digest
            return event

    def events(self, action_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            # A second adapter/store instance may have appended events; refresh
            # from disk and re-verify the chain before answering.
            self._load_ledger()
            if action_id is None:
                return [json.loads(canonical_json(event)) for event in self._events]
            return [
                json.loads(canonical_json(event))
                for event in self._events
                if event["action_id"] == action_id
            ]

    # ---- paths / actions ------------------------------------------------
    @staticmethod
    def _validate_action_id(action_id: str) -> str:
        if not isinstance(action_id, str) or not ACTION_ID_RE.fullmatch(action_id):
            raise StoreError(
                "invalid action_id (must match [A-Za-z0-9._-]{8,80})",
                action_id=action_id,
            )
        return action_id

    def action_path(self, action_id: str) -> Path:
        return self.actions_dir / f"{self._validate_action_id(action_id)}.json"

    def approval_path(self, approval_id: str) -> Path:
        if not re.fullmatch(r"apr_[0-9a-f]{24}", approval_id or ""):
            raise ApprovalError("approval_id_invalid", approval_id=approval_id)
        return self.approvals_dir / f"{approval_id}.json"

    def action_exists(self, action_id: str) -> bool:
        return self.action_path(action_id).exists()

    def save_action(self, snapshot: dict[str, Any]) -> None:
        action_id = self._validate_action_id(snapshot["action_id"])
        with self._lock:
            _atomic_write_json(self.action_path(action_id), snapshot)

    def load_action(self, action_id: str) -> dict[str, Any]:
        path = self.action_path(action_id)
        if not path.exists():
            raise ActionNotFound(action_id)
        try:
            snapshot = _read_json(path)
        except (OSError, json.JSONDecodeError) as exc:
            raise StoreIntegrityError(
                f"cannot read action snapshot for {action_id}"
            ) from exc
        if snapshot.get("schema") != SCHEMA_ACTION_STATE:
            raise StoreIntegrityError(f"action snapshot schema mismatch for {action_id}")
        return snapshot

    # ---- local idempotency bindings ------------------------------------
    def _load_bindings(self) -> dict[str, Any]:
        if not self.bindings_path.exists():
            return {"schema": BINDINGS_SCHEMA, "keys": {}}
        try:
            value = _read_json(self.bindings_path)
        except (OSError, json.JSONDecodeError) as exc:
            raise StoreIntegrityError("cannot read idempotency bindings") from exc
        if value.get("schema") != BINDINGS_SCHEMA or not isinstance(
            value.get("keys"), dict
        ):
            raise StoreIntegrityError("idempotency bindings have an unexpected shape")
        return value

    def _save_bindings(self, value: dict[str, Any]) -> None:
        _atomic_write_json(self.bindings_path, value)

    def prepare_action(self, request: dict[str, Any]) -> dict[str, Any]:
        envelope, env_digest = build_envelope(request)
        action_id = envelope["action_id"]
        key = envelope["idempotency_key"]
        p_digest = envelope["payload"]["digest_sha256"]
        fp = envelope_fingerprint(envelope)
        with self._lock:
            if self.action_exists(action_id):
                raise ActionExists(action_id)
            bindings = self._load_bindings()
            existing = bindings["keys"].get(key)
            if existing is not None:
                stored_p = existing.get("payload_digest")
                stored_fp = existing.get("request_fingerprint")
                if stored_p != p_digest:
                    raise IdempotencyKeyConflict(
                        key,
                        mismatched="payload_digest",
                        stored_payload_digest=stored_p,
                        received_payload_digest=p_digest,
                        stored_fingerprint=stored_fp,
                        received_fingerprint=fp,
                        source="local",
                    )
                if stored_fp != fp:
                    raise IdempotencyKeyConflict(
                        key,
                        mismatched="target_or_scope",
                        stored_payload_digest=stored_p,
                        received_payload_digest=p_digest,
                        stored_fingerprint=stored_fp,
                        received_fingerprint=fp,
                        source="local",
                    )
            snapshot: dict[str, Any] = {
                "schema": SCHEMA_ACTION_STATE,
                "action_id": action_id,
                "status": "prepared",
                "envelope": envelope,
                "envelope_digest": env_digest,
                "payload": request["payload"],
                "payload_digest": p_digest,
                "idempotency_key": key,
                "request_fingerprint": fp,
                "target": envelope["target"],
                "attempt": 0,
                "in_flight": None,
                "dispatch_receipt": None,
                "pre_state": None,
                "server_effect": None,
                "result": None,
                "approval_id": None,
                "approvals_consumed": [],
                "seen_observation_ids": [],
                "seen_nonces": [],
            }
            self.save_action(snapshot)
            if existing is None:
                bindings["keys"][key] = {
                    "payload_digest": p_digest,
                    "request_fingerprint": fp,
                    "envelope_digest": env_digest,
                    "action_id": action_id,
                    "target": envelope["target"],
                }
                self._save_bindings(bindings)
            self.append_event(
                action_id,
                "action_prepared",
                {
                    "envelope_digest": env_digest,
                    "payload_digest": p_digest,
                    "idempotency_key": key,
                    "request_fingerprint": fp,
                    "target": envelope["target"],
                },
            )
            return snapshot

    def check_idempotency_binding(self, action: dict[str, Any]) -> dict[str, str]:
        """Recompute digests and verify the immutable key/digest binding."""
        envelope = action["envelope"]
        key = action["idempotency_key"]
        env_digest = sha256_hex(ENVELOPE_DOMAIN + canonical_json(envelope))
        if env_digest != action["envelope_digest"]:
            raise StoreIntegrityError(
                "action envelope digest mismatch; refusing before dispatch",
                mismatched="envelope_digest",
                stored_envelope_digest=action["envelope_digest"],
                received_envelope_digest=env_digest,
            )
        computed_p = payload_digest(action["payload"])
        envelope_p = envelope["payload"]["digest_sha256"]
        if computed_p != envelope_p or computed_p != action["payload_digest"]:
            raise IdempotencyKeyConflict(
                key,
                mismatched="payload_digest",
                stored_payload_digest=envelope_p,
                received_payload_digest=computed_p,
                source="local_action_state",
                message=(
                    f"payload_digest mismatch for {key}: envelope={envelope_p}, "
                    f"recomputed={computed_p}; refusing before dispatch"
                ),
            )
        if envelope["idempotency_key"] != key:
            raise IdempotencyKeyConflict(
                envelope["idempotency_key"],
                mismatched="idempotency_key",
                stored_payload_digest=envelope_p,
                received_payload_digest=computed_p,
                source="local_action_state",
            )
        fp = envelope_fingerprint(envelope)
        if fp != action.get("request_fingerprint"):
            raise IdempotencyKeyConflict(
                key,
                mismatched="target_or_scope",
                stored_payload_digest=envelope_p,
                received_payload_digest=computed_p,
                stored_fingerprint=action.get("request_fingerprint"),
                received_fingerprint=fp,
                source="local_action_state",
            )
        bindings = self._load_bindings()
        binding = bindings["keys"].get(key)
        if binding is None:
            raise StoreIntegrityError(
                f"missing local idempotency binding for {key}",
                idempotency_key=key,
            )
        if binding.get("payload_digest") != computed_p:
            raise IdempotencyKeyConflict(
                key,
                mismatched="payload_digest",
                stored_payload_digest=binding.get("payload_digest"),
                received_payload_digest=computed_p,
                stored_fingerprint=binding.get("request_fingerprint"),
                received_fingerprint=fp,
                source="local_binding",
            )
        if binding.get("request_fingerprint") != fp:
            raise IdempotencyKeyConflict(
                key,
                mismatched="target_or_scope",
                stored_payload_digest=binding.get("payload_digest"),
                received_payload_digest=computed_p,
                stored_fingerprint=binding.get("request_fingerprint"),
                received_fingerprint=fp,
                source="local_binding",
            )
        return {
            "payload_digest": computed_p,
            "envelope_digest": env_digest,
            "request_fingerprint": fp,
        }

    # ---- approvals ------------------------------------------------------
    def create_approval(
        self,
        action_id: str,
        *,
        ttl_seconds: float = 300.0,
        approver: str = "fixture-reviewer",
    ) -> dict[str, Any]:
        if ttl_seconds < 0:
            raise ValueError("ttl_seconds must be >= 0")
        with self._lock:
            action = self.load_action(action_id)
            now = time.time()
            approval = {
                "schema": APPROVAL_SCHEMA,
                "approval_id": "apr_" + secrets.token_hex(12),
                "action_id": action["action_id"],
                "envelope_digest": action["envelope_digest"],
                "single_use": True,
                "approver": approver,
                "issued_at": utc_iso(now),
                "issued_at_epoch": now,
                "expires_at": utc_iso(now + ttl_seconds),
                "expires_at_epoch": now + ttl_seconds,
                "consumed_at": None,
                "consumed_at_epoch": None,
                "consumed_attempt": None,
            }
            _atomic_write_json(self.approval_path(approval["approval_id"]), approval)
            self.append_event(
                action["action_id"],
                "approval_created",
                {
                    "approval_id": approval["approval_id"],
                    "envelope_digest": approval["envelope_digest"],
                    "expires_at": approval["expires_at"],
                    "approver": approver,
                    "single_use": True,
                },
            )
            return approval

    def load_approval(self, approval_id: str) -> dict[str, Any]:
        path = self.approval_path(approval_id)
        if not path.exists():
            raise ApprovalError(
                "approval_not_found",
                f"approval not found: {approval_id}",
                approval_id=approval_id,
            )
        try:
            approval = _read_json(path)
        except (OSError, json.JSONDecodeError) as exc:
            raise ApprovalError(
                "approval_unreadable", approval_id=approval_id
            ) from exc
        if approval.get("schema") != APPROVAL_SCHEMA:
            raise ApprovalError("approval_schema_mismatch", approval_id=approval_id)
        return approval

    def check_approval(
        self,
        approval_id: str,
        action: dict[str, Any],
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        moment = time.time() if now is None else float(now)
        approval = self.load_approval(approval_id)
        if approval.get("action_id") != action["action_id"]:
            raise ApprovalError(
                "approval_action_mismatch",
                approval_id=approval_id,
                approval_action_id=approval.get("action_id"),
                action_id=action["action_id"],
            )
        if approval.get("envelope_digest") != action["envelope_digest"]:
            raise ApprovalError(
                "approval_envelope_digest_mismatch",
                f"approval bound to a different envelope_digest; refusing action "
                f"{action['action_id']}",
                mismatched="envelope_digest",
                approval_id=approval_id,
                approval_envelope_digest=approval.get("envelope_digest"),
                action_envelope_digest=action["envelope_digest"],
            )
        if approval.get("single_use") is not True:
            raise ApprovalError(
                "approval_not_single_use",
                approval_id=approval_id,
            )
        if approval.get("consumed_at") is not None:
            raise ApprovalError(
                "approval_already_consumed",
                f"approval {approval_id} was already consumed at "
                f"{approval.get('consumed_at')} (attempt "
                f"{approval.get('consumed_attempt')}); it cannot be reused",
                approval_id=approval_id,
                consumed_at=approval.get("consumed_at"),
                consumed_attempt=approval.get("consumed_attempt"),
            )
        try:
            expires_epoch = float(approval["expires_at_epoch"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ApprovalError(
                "approval_expiry_malformed", approval_id=approval_id
            ) from exc
        if moment >= expires_epoch:
            raise ApprovalError(
                "approval_expired",
                f"approval {approval_id} expired at {approval.get('expires_at')}",
                approval_id=approval_id,
                expires_at=approval.get("expires_at"),
            )
        return approval

    def consume_approval(
        self,
        approval_id: str,
        action: dict[str, Any],
        attempt: int,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        moment = time.time() if now is None else float(now)
        with self._lock:
            approval = self.check_approval(approval_id, action, now=moment)
            approval["consumed_at"] = utc_iso(moment)
            approval["consumed_at_epoch"] = moment
            approval["consumed_attempt"] = int(attempt)
            _atomic_write_json(self.approval_path(approval_id), approval)
            self.append_event(
                action["action_id"],
                "approval_consumed",
                {
                    "approval_id": approval_id,
                    "attempt": int(attempt),
                    "envelope_digest": action["envelope_digest"],
                },
            )
            return approval
