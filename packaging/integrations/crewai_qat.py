"""Minimal CrewAI callback adapter for QAT.

CrewAI is optional and is never imported here. This module targets CrewAI's
public callable callback contract: pass ``QatCrewCallback().step`` as
``step_callback`` and ``QatCrewCallback().task`` as ``task_callback`` (or wrap
an existing callback with :func:`with_qat_crew_callback`). It records JSONL
telemetry and does not claim to be a signed proof or a tool-level policy gate.

Environment:
    QAT_EVENTS_FILE                 JSONL output (default: .state/events.jsonl)
    QAT_EVENTS_INCLUDE_PAYLOADS=1   include truncated callback previews
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Union

from qat_proof import append_record, seal_proof

__all__ = ["QatCrewCallback", "with_qat_crew_callback"]

_ADAPTER = "crewai_qat"
_MAX_PREVIEW_CHARS = 2000


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _default_events_file() -> Path:
    return Path(os.environ.get("QAT_EVENTS_FILE") or ".state/events.jsonl").expanduser()


def _canonical_payload(value: Any) -> bytes:
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = repr(value)
    return text.encode("utf-8")


def _payload_info(value: Any, include_payload: bool) -> Dict[str, Any]:
    raw = _canonical_payload(value)
    info: Dict[str, Any] = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    }
    if include_payload:
        text = raw.decode("utf-8", errors="replace")
        info["preview"] = text[:_MAX_PREVIEW_CHARS]
        info["preview_truncated"] = len(text) > _MAX_PREVIEW_CHARS
    return info


def _scalar_fields(value: Any) -> Dict[str, Any]:
    """Best-effort tool/agent labels from AgentAction-like or mapping values."""
    fields: Dict[str, Any] = {}
    mapping = value if isinstance(value, Mapping) else getattr(value, "__dict__", {})
    for key in ("tool", "agent", "agent_name", "name"):
        raw = mapping.get(key) if isinstance(mapping, Mapping) else getattr(value, key, None)
        if isinstance(raw, (str, int, float, bool)):
            fields[key] = raw
    return fields


class QatCrewCallback:
    """Callable logger for CrewAI step/task callbacks.

    ``step_callback=callback.step`` and ``task_callback=callback.task`` work
    without importing CrewAI. Calling the instance directly records a step.
    """

    def __init__(
        self,
        events_file: Optional[Union[str, os.PathLike]] = None,
        *,
        include_payloads: Optional[bool] = None,
        proof_out: Optional[Union[str, os.PathLike]] = None,
        qat_cmd: Optional[Union[str, os.PathLike, Sequence[str]]] = None,
    ) -> None:
        self.events_file = (
            Path(events_file).expanduser() if events_file is not None else _default_events_file()
        )
        if include_payloads is None:
            include_payloads = _env_bool("QAT_EVENTS_INCLUDE_PAYLOADS")
        self.include_payloads = bool(include_payloads)
        self.proof_out = Path(proof_out).expanduser() if proof_out is not None else (
            Path(os.environ["QAT_PROOF_OUT"]).expanduser() if os.environ.get("QAT_PROOF_OUT") else None
        )
        if qat_cmd is None:
            self.qat_cmd = [os.environ.get("QAT_BIN") or "qat"]
        elif isinstance(qat_cmd, (str, os.PathLike)):
            self.qat_cmd = [os.fspath(qat_cmd)]
        else:
            self.qat_cmd = list(qat_cmd)
        self._lock = threading.Lock()

    def _record(self, kind: str, args: tuple, kwargs: dict) -> None:
        if len(args) == 1 and not kwargs:
            value: Any = args[0]
        elif args or kwargs:
            value = {"args": list(args), "kwargs": kwargs}
        else:
            value = None
        info = _payload_info(value, self.include_payloads)
        event: Dict[str, Any] = {
            "ts": _utc_now(),
            "event_id": uuid.uuid4().hex,
            "adapter": _ADAPTER,
            "event": f"crew_{kind}",
            "callback": kind,
            "payload_sha256": info["sha256"],
            "payload_bytes": info["bytes"],
        }
        event.update(_scalar_fields(value))
        if "preview" in info:
            event["payload_preview"] = info["preview"]
            event["payload_preview_truncated"] = info["preview_truncated"]
        self.events_file.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":"), default=str)
        with self._lock, self.events_file.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        if self.proof_out is not None:
            append_record(
                f"crew:{kind}",
                {
                    "adapter": _ADAPTER,
                    "event": event["event"],
                    "tool": event.get("tool"),
                    "event_id": event["event_id"],
                },
                qat_cmd=self.qat_cmd,
            )

    def step(self, *args: Any, **kwargs: Any) -> None:
        """CrewAI ``step_callback``: record a ``crew_step`` event."""
        self._record("step", args, kwargs)

    def task(self, *args: Any, **kwargs: Any) -> None:
        """CrewAI ``task_callback``: record a ``crew_task`` event."""
        self._record("task", args, kwargs)

    def __call__(self, *args: Any, **kwargs: Any) -> None:
        self.step(*args, **kwargs)

    def pre_tool(self, ctx: Any) -> None:
        """CrewAI ``PRE_TOOL_CALL`` hook: record the tool name before it runs."""
        self._record("tool_start", ( {"tool": getattr(ctx, "tool_name", None)}, ), {})

    def post_tool(self, ctx: Any) -> None:
        """CrewAI ``POST_TOOL_CALL`` hook: record the tool name after it runs."""
        self._record("tool_end", ( {"tool": getattr(ctx, "tool_name", None)}, ), {})

    def seal(self) -> Dict[str, Any]:
        if self.proof_out is None:
            raise RuntimeError("seal() needs proof_out or QAT_PROOF_OUT")
        return seal_proof(self.proof_out, qat_cmd=self.qat_cmd)


def with_qat_crew_callback(
    fn: Optional[Callable[..., Any]] = None,
    *,
    kind: str = "step",
    events_file: Optional[Union[str, os.PathLike]] = None,
    include_payloads: Optional[bool] = None,
) -> Union[Callable[..., Any], Callable[[Callable[..., Any]], Callable[..., Any]]]:
    """Decorate an existing CrewAI callback: log the event, then call it.

    ``@with_qat_crew_callback(kind="step")`` wraps ``fn(step)``;
    ``with_qat_crew_callback(fn, kind="task", ...)`` wraps immediately.
    ``kind`` is ``"step"`` or ``"task"``.
    """
    if kind not in {"step", "task"}:
        raise ValueError("kind must be 'step' or 'task'")
    callback = QatCrewCallback(events_file=events_file, include_payloads=include_payloads)

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if not callable(func):
            raise TypeError("with_qat_crew_callback expects a callable")

        @functools.wraps(func)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            getattr(callback, kind)(*args, **kwargs)
            return func(*args, **kwargs)

        return wrapped

    if fn is not None:
        return decorator(fn)
    return decorator
