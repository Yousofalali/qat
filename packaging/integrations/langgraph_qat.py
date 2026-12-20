"""LangGraph / LangChain callback adapter for QAT.

This is a thin, optional adapter: QAT's CLI and signed ``.qat-proof`` bundles
remain the source of evidence. The handler records tool start/end metadata as
JSONL and can optionally mirror each event to the local signed ledger with
``qat ledger append``.

LangChain is optional. When installed, the handler subclasses its callback
base so it can be passed in ``config={"callbacks": [...]}``; otherwise the
pure-Python fallback below still works on its own.

Environment:
    QAT_EVENTS_FILE                 JSONL output (default: .state/events.jsonl)
    QAT_EVENTS_INCLUDE_PAYLOADS=1   include truncated input/output previews
    QAT_MIRROR_LEDGER=1             mirror events via ``qat ledger append``
    QAT_BIN                         qat executable for the optional mirror
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from qat_proof import append_record, seal_proof

try:  # LangChain >= 0.2 / LangGraph
    from langchain_core.callbacks import BaseCallbackHandler
except ImportError:
    try:  # older LangChain
        from langchain.callbacks.base import BaseCallbackHandler
    except ImportError:

        class BaseCallbackHandler:  # type: ignore[no-redef]
            """Pure-Python fallback so this module imports without LangChain."""


__all__ = ["QatFlightCallbackHandler"]

_ADAPTER = "langgraph_qat"
_MAX_PREVIEW_CHARS = 2000
_MAX_LABEL_CHARS = 200


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _default_events_file() -> Path:
    return Path(os.environ.get("QAT_EVENTS_FILE") or ".state/events.jsonl").expanduser()


def _qat_command() -> List[str]:
    return [os.environ.get("QAT_BIN") or "qat"]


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


def _tool_name(serialized: Any, fallback: Optional[str] = None) -> str:
    name: Any = None
    if isinstance(serialized, Mapping):
        name = serialized.get("name")
        if not name and isinstance(serialized.get("kwargs"), Mapping):
            name = serialized["kwargs"].get("name")
    else:
        name = getattr(serialized, "name", None)
    return str(name or fallback or "unknown_tool")


class QatFlightCallbackHandler(BaseCallbackHandler):
    """Record LangGraph/LangChain tool activity for QAT.

    Args:
        events_file: JSONL destination. Defaults to ``QAT_EVENTS_FILE`` or
            ``.state/events.jsonl``.
        include_payloads: Include truncated previews. Defaults to
            ``QAT_EVENTS_INCLUDE_PAYLOADS``; hashes and byte counts are always
            recorded.
        mirror_ledger: Best-effort ``qat ledger append`` mirror. Defaults to
            ``QAT_MIRROR_LEDGER``. A mirror failure never blocks the agent;
            inspect ``mirror_errors``.
        qat_cmd: Command prefix for the mirror (default: ``QAT_BIN`` or
            ``qat``). Tests may inject ``[sys.executable, "fake_qat.py"]``.
        mirror_timeout: Seconds before a mirror subprocess is abandoned.
    """

    def __init__(
        self,
        events_file: Optional[Union[str, os.PathLike]] = None,
        *,
        include_payloads: Optional[bool] = None,
        mirror_ledger: Optional[bool] = None,
        qat_cmd: Optional[Union[str, os.PathLike, Sequence[str]]] = None,
        mirror_timeout: float = 5.0,
        proof_out: Optional[Union[str, os.PathLike]] = None,
    ) -> None:
        try:
            super().__init__()
        except TypeError:
            pass
        self.events_file = Path(events_file).expanduser() if events_file is not None else _default_events_file()
        if include_payloads is None:
            include_payloads = _env_bool("QAT_EVENTS_INCLUDE_PAYLOADS")
        if mirror_ledger is None:
            mirror_ledger = _env_bool("QAT_MIRROR_LEDGER")
        self.include_payloads = bool(include_payloads)
        self.mirror_ledger = bool(mirror_ledger)
        if qat_cmd is None:
            self.qat_cmd = _qat_command()
        elif isinstance(qat_cmd, (str, os.PathLike)):
            self.qat_cmd = [os.fspath(qat_cmd)]
        else:
            self.qat_cmd = list(qat_cmd)
        self.mirror_timeout = mirror_timeout
        self.proof_out = Path(proof_out).expanduser() if proof_out is not None else (
            Path(os.environ["QAT_PROOF_OUT"]).expanduser() if os.environ.get("QAT_PROOF_OUT") else None
        )
        self.mirror_errors: List[str] = []
        self._starts: Dict[str, Tuple[str, float, str]] = {}
        self._lock = threading.Lock()

    # -- JSONL output -------------------------------------------------------

    def _write_event(self, event: Dict[str, Any]) -> None:
        self.events_file.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":"), default=str)
        with self._lock, self.events_file.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    # -- optional qat subprocess mirror ------------------------------------

    def _mirror(self, event: Dict[str, Any]) -> None:
        if not self.mirror_ledger:
            return
        tool = event.get("tool") or "unknown_tool"
        label = f"tool:{str(tool)[:_MAX_LABEL_CHARS]}"
        attrs = [
            f"adapter={_ADAPTER}",
            f"event={event.get('event', '')}",
            f"tool={tool}",
            f"event_id={event.get('event_id', '')}",
        ]
        if event.get("duration_ms") is not None:
            attrs.append(f"duration_ms={event['duration_ms']}")
        cmd = [
            *self.qat_cmd,
            "ledger",
            "append",
            "--kind",
            "skill-artifact",
            "--label",
            label,
            "--evidence",
            "observed",
            "--json",
        ]
        for attr in attrs:
            cmd.extend(["--attribute", attr])
        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.mirror_timeout,
                check=False,
            )
            if completed.returncode != 0:
                detail = (completed.stderr or completed.stdout or "").strip()[:500]
                self.mirror_errors.append(
                    f"qat ledger append exited {completed.returncode}: {detail}".strip()
                )
        except (OSError, subprocess.SubprocessError) as exc:
            self.mirror_errors.append(f"qat ledger append failed: {exc}")

    # -- LangChain callback surface ---------------------------------------

    def on_tool_start(
        self,
        serialized: Optional[Dict[str, Any]] = None,
        input_str: Optional[str] = None,
        *,
        run_id: Any = None,
        parent_run_id: Any = None,
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        inputs: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> None:
        """Run when a tool starts; hashes the input and emits ``tool_start``."""
        tool = _tool_name(serialized, kwargs.get("name"))
        run_key = str(run_id) if run_id is not None else "__no_run_id__"
        payload = inputs if inputs is not None else input_str
        event: Dict[str, Any] = {
            "ts": _utc_now(),
            "event_id": uuid.uuid4().hex,
            "adapter": _ADAPTER,
            "event": "tool_start",
            "tool": tool,
            "run_id": str(run_id) if run_id is not None else None,
            "parent_run_id": str(parent_run_id) if parent_run_id is not None else None,
        }
        info = _payload_info(payload, self.include_payloads)
        event["input_sha256"] = info["sha256"]
        event["input_bytes"] = info["bytes"]
        if "preview" in info:
            event["input_preview"] = info["preview"]
            event["input_preview_truncated"] = info["preview_truncated"]
        with self._lock:
            self._starts[run_key] = (event["event_id"], time.perf_counter(), tool)
        self._write_event(event)
        self._mirror(event)
        self._sign(event)

    def on_tool_end(
        self,
        output: Any = None,
        *,
        run_id: Any = None,
        parent_run_id: Any = None,
        tags: Optional[List[str]] = None,
        **kwargs: Any,
    ) -> None:
        """Run when a tool ends; emits ``tool_end`` with duration and output hash."""
        run_key = str(run_id) if run_id is not None else "__no_run_id__"
        with self._lock:
            start = self._starts.pop(run_key, None)
        start_event_id, started_at, tool = start if start is not None else (None, None, None)
        tool = tool or _tool_name(kwargs.get("serialized"), kwargs.get("name"))
        event: Dict[str, Any] = {
            "ts": _utc_now(),
            "event_id": uuid.uuid4().hex,
            "adapter": _ADAPTER,
            "event": "tool_end",
            "tool": tool,
            "run_id": str(run_id) if run_id is not None else None,
            "parent_run_id": str(parent_run_id) if parent_run_id is not None else None,
            "start_event_id": start_event_id,
            "duration_ms": round((time.perf_counter() - started_at) * 1000.0, 3)
            if started_at is not None
            else None,
        }
        info = _payload_info(output, self.include_payloads)
        event["output_sha256"] = info["sha256"]
        event["output_bytes"] = info["bytes"]
        if "preview" in info:
            event["output_preview"] = info["preview"]
            event["output_preview_truncated"] = info["preview_truncated"]
        self._write_event(event)
        self._mirror(event)
        self._sign(event)

    def _sign(self, event: Dict[str, Any]) -> None:
        if self.proof_out is None:
            return
        append_record(
            f"tool:{event.get('tool') or 'unknown_tool'}",
            {
                "adapter": _ADAPTER,
                "event": event.get("event"),
                "tool": event.get("tool"),
                "event_id": event.get("event_id"),
            },
            qat_cmd=self.qat_cmd,
            timeout=self.mirror_timeout,
        )

    def seal(self) -> Dict[str, Any]:
        """Export and verify a proof of the signed records written so far."""
        if self.proof_out is None:
            raise RuntimeError("seal() needs proof_out or QAT_PROOF_OUT")
        return seal_proof(self.proof_out, qat_cmd=self.qat_cmd)
