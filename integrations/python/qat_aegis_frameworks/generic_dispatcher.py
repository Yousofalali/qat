"""Framework-agnostic guarded tool dispatcher.

STATUS: **tested end-to-end against the real qat binary**; no external framework
needed. Use this from a custom agent loop, an AutoGen/Microsoft Agent Framework
wrapper, or any dispatcher that maps tool names to callables.

The dispatcher is a routing and policy layer, not a sandbox for the whole
agent process. Only actions routed through it are judged by qat Aegis.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Callable

from qat_aegis_guard import GuardResult, ToolAction, guard_tool

from .common import format_guard_result, guard_result_payload


@dataclass
class _RegisteredTool:
    name: str
    action: Any
    description: str
    commit: bool
    policy: Any
    on_block: Any


class GuardedToolDispatcher:
    """Map tool names to action builders and run them through qat Aegis.

    Example (tested in ``test_adapters.py``)::

        dispatcher = GuardedToolDispatcher(workspace, home=home, commit=False)
        dispatcher.register("write_doc", lambda ctx, target, text: ctx.python(
            "scripts/write_doc.py", target, text
        ))
        payload = dispatcher.dispatch("write_doc", "docs/note.md", "hello")
        assert payload["status"] == "allowed_trial"

    An ``action`` may be:

    * a callable ``action(ctx, *args, **kwargs) -> argv | ToolAction | str``
      (the dispatcher passes tool arguments through);
    * an argv sequence or shell string, in which case dispatch must not be
      given extra arguments.
    """

    def __init__(
        self,
        workspace: str | os.PathLike[str],
        *,
        commit: bool = False,
        policy: Any = None,
        on_block: Any = None,
        home: str | os.PathLike[str] | None = None,
        preview: bool = False,
        qat_bin: str | os.PathLike[str] | None = None,
        python_bin: str | os.PathLike[str] | None = None,
        timeout_ms: int = 30_000,
    ) -> None:
        self.workspace = workspace
        self.commit = commit
        self.policy = policy
        self.on_block = on_block
        self.home = home
        self.preview = preview
        self.qat_bin = qat_bin
        self.python_bin = python_bin
        self.timeout_ms = timeout_ms
        self._tools: dict[str, _RegisteredTool] = {}

    def register(
        self,
        name: str,
        action: Any,
        *,
        description: str = "",
        commit: bool | None = None,
        policy: Any = ...,
        on_block: Any = ...,
    ) -> "GuardedToolDispatcher":
        """Register a tool. Per-tool ``commit``/``policy``/``on_block`` override dispatcher defaults."""
        if not isinstance(name, str) or not name.strip():
            raise ValueError("tool name must be a non-empty string")
        if name in self._tools:
            raise ValueError(f"tool {name!r} is already registered")
        if not callable(action) and not isinstance(
            action, (str, os.PathLike, list, tuple, ToolAction)
        ):
            raise TypeError("action must be a callable, argv sequence, or shell string")
        self._tools[name] = _RegisteredTool(
            name=name,
            action=action,
            description=description,
            commit=self.commit if commit is None else bool(commit),
            policy=self.policy if policy is ... else policy,
            on_block=self.on_block if on_block is ... else on_block,
        )
        return self

    def unregister(self, name: str) -> None:
        """Remove a registered tool (raises KeyError if absent)."""
        del self._tools[name]

    def names(self) -> list[str]:
        """Registered tool names in insertion order."""
        return list(self._tools)

    def describe(self) -> list[dict[str, str]]:
        """A minimal tool catalogue for an agent prompt."""
        return [
            {"name": tool.name, "description": tool.description}
            for tool in self._tools.values()
        ]

    def call(self, name: str, *args: Any, **kwargs: Any) -> GuardResult:
        """Run a registered tool and return the raw :class:`GuardResult`."""
        if name not in self._tools:
            raise KeyError(f"unknown guarded tool: {name}")
        tool = self._tools[name]
        if callable(tool.action):
            builder: Callable[[Any], Any] = lambda ctx: tool.action(ctx, *args, **kwargs)
        else:
            if args or kwargs:
                raise TypeError(
                    f"tool {name!r} is a fixed command and takes no arguments; "
                    f"got args={args!r} kwargs={kwargs!r}"
                )
            builder = lambda ctx: tool.action
        return guard_tool(
            name,
            builder,
            workspace=self.workspace,
            commit=tool.commit,
            policy=tool.policy,
            on_block=tool.on_block,
            home=self.home,
            preview=self.preview,
            qat_bin=self.qat_bin,
            python_bin=self.python_bin,
            timeout_ms=self.timeout_ms,
        )

    def dispatch(self, name: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Run a registered tool and return the JSON-safe payload for the agent."""
        return guard_result_payload(self.call(name, *args, **kwargs))

    def dispatch_text(self, name: str, *args: Any, **kwargs: Any) -> str:
        """Run a registered tool and return deterministic JSON text."""
        result = self.call(name, *args, **kwargs)
        return format_guard_result(result)
