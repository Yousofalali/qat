"""Thin policy guard for synchronous OpenAI Agents SDK tool functions.

``with_qat_guard(fn, ...)`` and ``QatGuard(...)`` wrap a normal Python tool
function. Before the tool runs, the wrapper submits one caller-constructed
request to ``qat brain decide --input -`` and runs the tool only when the T0
verdict is ``allow``. ``deny`` and ``review`` raise ``QatPolicyDenied``.

This is not a sandbox and does not inspect tool arguments automatically. A
static target/scope applies to every call; pass ``request_factory`` when the
request must vary per call. ``evidence="observed"`` and ``risk="low"`` are
adapter defaults (T0 needs both for an allow) and remain caller assertions.

Environment:
    QAT_BIN             qat executable (default: qat on PATH)
    QAT_EVENTS_FILE     policy-decision JSONL (default: .state/events.jsonl)
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Union

from qat_proof import append_record, seal_proof

__all__ = ["QatGuard", "QatGuardError", "QatPolicyDenied", "QatRunHooks", "with_qat_guard"]

_ADAPTER = "openai_agents_qat"


class QatGuardError(RuntimeError):
    """The guard could not obtain a valid policy decision."""


class QatPolicyDenied(PermissionError):
    """QAT returned deny (or review with allow_review=False)."""

    def __init__(self, message: str, decision: Optional[Mapping[str, Any]] = None) -> None:
        super().__init__(message)
        self.decision: Dict[str, Any] = dict(decision or {})
        self.verdict: Optional[str] = self.decision.get("verdict")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _default_events_file() -> Path:
    return Path(os.environ.get("QAT_EVENTS_FILE") or ".state/events.jsonl").expanduser()


def _resolve_qat_cmd(qat_cmd: Optional[Union[str, os.PathLike, Sequence[str]]]) -> list:
    if qat_cmd is None:
        return [os.environ.get("QAT_BIN") or "qat"]
    if isinstance(qat_cmd, (str, os.PathLike)):
        return [os.fspath(qat_cmd)]
    return [os.fspath(part) for part in qat_cmd]


class QatGuard:
    """Decorator that checks ``qat brain decide`` before running a tool.

    Use either form::

        @QatGuard(action="recon", target="127.0.0.1", scope={...})
        def lookup_host(host): ...

        @with_qat_guard(action="recon", target="127.0.0.1", scope={...})
        def lookup_host(host): ...

    ``QatGuard`` can also wrap immediately: ``QatGuard(fn, ...)``.
    """

    def __init__(
        self,
        fn: Optional[Callable[..., Any]] = None,
        *,
        action: Optional[str] = None,
        target: Optional[str] = None,
        scope: Optional[Mapping[str, Any]] = None,
        evidence: str = "observed",
        risk: str = "low",
        operator_decision: Optional[bool] = None,
        attributes: Optional[Mapping[str, Any]] = None,
        request_factory: Optional[Callable[..., Mapping[str, Any]]] = None,
        qat_cmd: Optional[Union[str, os.PathLike, Sequence[str]]] = None,
        timeout: float = 5.0,
        events_file: Optional[Union[str, os.PathLike]] = None,
        allow_review: bool = False,
        proof_out: Optional[Union[str, os.PathLike]] = None,
    ) -> None:
        self._action = action
        self._target = target
        self._scope = dict(scope) if scope is not None else None
        self._evidence = evidence
        self._risk = risk
        self._operator_decision = operator_decision
        self._attributes = dict(attributes) if attributes is not None else None
        self._request_factory = request_factory
        self._qat_cmd_arg = qat_cmd
        self._timeout = timeout
        self._events_file_arg = events_file
        self._allow_review = allow_review
        self.proof_out = Path(proof_out).expanduser() if proof_out is not None else (
            Path(os.environ["QAT_PROOF_OUT"]).expanduser() if os.environ.get("QAT_PROOF_OUT") else None
        )

        self.fn: Optional[Callable[..., Any]] = None
        self.tool_name = ""
        self.qat_cmd: list = []
        self.events_file: Optional[Path] = None
        self._log_lock = threading.Lock()
        if fn is not None:
            self._bind(fn)

    def _bind(self, fn: Callable[..., Any]) -> None:
        if not callable(fn):
            raise TypeError("QatGuard expects a callable tool function")
        self.fn = fn
        self.tool_name = str(getattr(fn, "__name__", fn.__class__.__name__))
        self.qat_cmd = _resolve_qat_cmd(self._qat_cmd_arg)
        if not self.qat_cmd:
            raise QatGuardError("qat_cmd must contain at least one command element")
        self.events_file = (
            Path(self._events_file_arg).expanduser()
            if self._events_file_arg is not None
            else _default_events_file()
        )
        functools.update_wrapper(self, fn, updated=())

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        # Used as @QatGuard(...): the factory instance receives the tool function.
        if self.fn is None:
            if len(args) == 1 and not kwargs and callable(args[0]):
                return QatGuard(
                    args[0],
                    action=self._action,
                    target=self._target,
                    scope=self._scope,
                    evidence=self._evidence,
                    risk=self._risk,
                    operator_decision=self._operator_decision,
                    attributes=self._attributes,
                    request_factory=self._request_factory,
                    qat_cmd=self._qat_cmd_arg,
                    timeout=self._timeout,
                    events_file=self._events_file_arg,
                    allow_review=self._allow_review,
                    proof_out=self.proof_out,
                )
            raise TypeError(
                "QatGuard must decorate a callable; use @QatGuard(...) or "
                "@with_qat_guard(...) above the tool function"
            )
        return self._invoke(*args, **kwargs)

    def __get__(self, instance: Any, owner: Any = None) -> Any:
        if instance is None or self.fn is None:
            return self
        return functools.partial(self.__call__, instance)

    # -- request / policy ---------------------------------------------------

    def _build_request(self, args: tuple, kwargs: dict) -> Dict[str, Any]:
        if self._request_factory is not None:
            request = self._request_factory(*args, **kwargs)
            if not isinstance(request, Mapping):
                raise QatGuardError("request_factory must return a mapping")
            return dict(request)
        if self._target is None or self._target == "":
            raise QatGuardError(
                f"QatGuard on '{self.tool_name}' needs target=... (or request_factory=...)"
            )
        if self._scope is not None and not isinstance(self._scope, Mapping):
            raise QatGuardError("scope must be a mapping or None")
        attrs: Dict[str, Any] = {"adapter": _ADAPTER, "tool": self.tool_name}
        if self._attributes:
            attrs.update(self._attributes)
        request: Dict[str, Any] = {
            "action": self._action if self._action is not None else self.tool_name,
            "target": self._target,
            "scope": dict(self._scope) if self._scope is not None else None,
            "evidence": self._evidence,
            "risk": self._risk,
            "attributes": attrs,
        }
        if self._operator_decision is not None:
            request["operator_decision"] = self._operator_decision
        return request

    def _decide(self, request: Dict[str, Any]) -> tuple:
        try:
            payload = json.dumps(request, ensure_ascii=False, separators=(",", ":"), default=str)
        except (TypeError, ValueError) as exc:
            raise QatGuardError(f"could not serialize the QAT request: {exc}") from exc
        cmd = [*self.qat_cmd, "brain", "decide", "--input", "-"]
        try:
            completed = subprocess.run(
                cmd,
                input=payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self._timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise QatGuardError(
                f"qat executable not found ({self.qat_cmd[0]!r}); install QAT or set QAT_BIN"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise QatGuardError(
                f"qat brain decide timed out after {self._timeout:g}s"
            ) from exc
        except OSError as exc:
            raise QatGuardError(f"could not run qat brain decide: {exc}") from exc

        if completed.returncode not in (0, 3):
            detail = (completed.stderr or completed.stdout or "no output").strip()[:500]
            raise QatGuardError(
                f"qat brain decide exited {completed.returncode}: {detail}"
            )
        try:
            decision = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            detail = (completed.stderr or completed.stdout or "no output").strip()[:500]
            raise QatGuardError(
                f"qat brain decide did not return JSON (exit {completed.returncode}): {detail}"
            ) from exc
        if not isinstance(decision, Mapping):
            raise QatGuardError("qat brain decide returned a non-object JSON value")
        verdict = str(decision.get("verdict", "")).lower()
        if verdict not in {"allow", "deny", "review"}:
            raise QatGuardError(f"qat brain decide returned unknown verdict {verdict!r}")
        if completed.returncode == 3 and verdict != "deny":
            raise QatGuardError("qat brain decide exited 3 without a deny verdict")
        return dict(decision), payload

    # -- logging / invocation ----------------------------------------------

    def _append_event(self, event: Dict[str, Any]) -> None:
        if self.events_file is None:
            return
        self.events_file.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":"), default=str)
        with self._log_lock, self.events_file.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    def _invoke(self, *args: Any, **kwargs: Any) -> Any:
        assert self.fn is not None
        request = self._build_request(args, kwargs)
        started = time.perf_counter()
        decision, payload = self._decide(request)
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        verdict = str(decision.get("verdict", "")).lower()
        allowed = verdict == "allow" or (verdict == "review" and self._allow_review)
        event = {
            "ts": _utc_now(),
            "event_id": uuid.uuid4().hex,
            "adapter": _ADAPTER,
            "event": "policy_decision",
            "tool": self.tool_name,
            "action": request.get("action"),
            "target": request.get("target"),
            "verdict": verdict,
            "allowed": allowed,
            "reasons": decision.get("reasons", []),
            "decision_hash": decision.get("decision_hash"),
            "policy_version": decision.get("policy_version"),
            "tier": decision.get("tier"),
            "request_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
            "duration_ms": elapsed_ms,
        }
        self._append_event(event)
        if self.proof_out is not None:
            append_record(
                f"tool:{self.tool_name}",
                {
                    "adapter": _ADAPTER,
                    "event": "policy_decision",
                    "tool": self.tool_name,
                    "verdict": verdict,
                    "allowed": allowed,
                    "decision_hash": decision.get("decision_hash"),
                },
                qat_cmd=self.qat_cmd,
                timeout=self._timeout,
            )
        if not allowed:
            reasons = decision.get("reasons") or []
            if isinstance(reasons, str):
                reasons = [reasons]
            reason_text = "; ".join(str(reason) for reason in list(reasons)[:3])
            message = f"QAT guard {'held' if verdict == 'review' else 'denied'} tool '{self.tool_name}' (verdict={verdict})"
            if reason_text:
                message += f": {reason_text}"
            raise QatPolicyDenied(message, decision)
        return self.fn(*args, **kwargs)

    def seal(self) -> Dict[str, Any]:
        if self.proof_out is None:
            raise RuntimeError("seal() needs proof_out or QAT_PROOF_OUT")
        return seal_proof(self.proof_out, qat_cmd=self.qat_cmd)


class QatRunHooks:
    """OpenAI Agents SDK run hooks that write signed tool records.

    The SDK calls ``on_tool_start`` and ``on_tool_end`` with
    ``(context, agent, tool)``. Pass an instance as ``hooks=`` to
    ``Runner.run``. ``seal()`` exports and verifies the proof.
    """

    def __init__(
        self,
        *,
        proof_out: Optional[Union[str, os.PathLike]] = None,
        qat_cmd: Optional[Union[str, os.PathLike, Sequence[str]]] = None,
    ) -> None:
        self.proof_out = Path(proof_out).expanduser() if proof_out is not None else (
            Path(os.environ["QAT_PROOF_OUT"]).expanduser() if os.environ.get("QAT_PROOF_OUT") else None
        )
        self.qat_cmd = _resolve_qat_cmd(qat_cmd)

    def _tool_name(self, context: Any, tool: Any) -> str:
        name = getattr(context, "tool_name", None) or getattr(tool, "name", None)
        return str(name or "unknown_tool")

    def record_tool_start(self, context: Any, agent: Any, tool: Any) -> None:
        if self.proof_out is None:
            return
        append_record(
            f"tool:{self._tool_name(context, tool)}",
            {"adapter": _ADAPTER, "event": "tool_start", "tool": self._tool_name(context, tool)},
            qat_cmd=self.qat_cmd,
        )

    def record_tool_end(self, context: Any, agent: Any, tool: Any, result: Any = None) -> None:
        if self.proof_out is None:
            return
        append_record(
            f"tool:{self._tool_name(context, tool)}",
            {"adapter": _ADAPTER, "event": "tool_end", "tool": self._tool_name(context, tool)},
            qat_cmd=self.qat_cmd,
        )

    async def on_tool_start(self, context: Any, agent: Any, tool: Any) -> None:
        self.record_tool_start(context, agent, tool)

    async def on_tool_end(self, context: Any, agent: Any, tool: Any, result: Any) -> None:
        self.record_tool_end(context, agent, tool, result)

    def seal(self) -> Dict[str, Any]:
        if self.proof_out is None:
            raise RuntimeError("seal() needs proof_out or QAT_PROOF_OUT")
        return seal_proof(self.proof_out, qat_cmd=self.qat_cmd)


def with_qat_guard(
    fn: Optional[Callable[..., Any]] = None,
    **guard_options: Any,
) -> Union[QatGuard, Callable[[Callable[..., Any]], QatGuard]]:
    """Return a guarded function, or a decorator when called with options.

    ``with_qat_guard(tool, ...)`` returns the guard immediately;
    ``@with_qat_guard(...)`` returns a decorator.
    """
    return QatGuard(fn, **guard_options)
