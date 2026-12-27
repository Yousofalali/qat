"""Claude Agent SDK integration pattern: in-process MCP tool + PreToolUse hook.

STATUS
------
* Tested: ``guarded_write_doc`` (real qat binary) and the pure-Python
  ``make_pre_tool_use_hook`` callback in
  ``integrations/python/tests/test_adapters.py``.
* Sample only: ``build_claude_options`` / ``build_guarded_mcp_server`` were
  **not executed against the Claude Agent SDK** on the build host
  (``claude-agent-sdk`` was not installed). The API shapes follow the
  published Python Agent SDK docs for ``@tool``, ``create_sdk_mcp_server``,
  ``ClaudeAgentOptions``, ``HookMatcher`` and ``PreToolUse`` hooks.

Why two layers?
---------------
1. A custom in-process MCP tool (``write_doc``) performs the write through the
   qat trial and returns the decision/proof paths. This is where the effect
   actually happens.
2. A ``PreToolUse`` hook (registered with ``on_failure="block"``) denies the
   built-in ``Write``, ``Edit``, ``NotebookEdit`` and ``Bash`` tools so the
   model cannot bypass the guard by editing the real workspace directly.
   ``build_claude_options`` also removes all built-ins by default with
   ``tools=[]``; keep the hook when you allow selected built-ins.

The hook is a defect-prevention control for the agent's tool routing, not an
OS sandbox. A Bash call that is not routed through the guard is not covered.
"""
from __future__ import annotations

import asyncio
import os
from typing import Any, Callable

from .common import format_guard_result, run_guarded_write_doc

GUARDED_TOOL_NAME = "write_doc"
DEFAULT_SERVER_NAME = "qat_guarded_workspace"
DIRECT_WRITE_TOOLS = "Write|Edit|NotebookEdit|Bash"


def guarded_write_doc(
    workspace: str | os.PathLike[str],
    target: str,
    text: str,
    *,
    commit: bool = False,
    policy: Any = None,
    on_block: Any = None,
    home: str | os.PathLike[str] | None = None,
    preview: bool = False,
    qat_bin: str | os.PathLike[str] | None = None,
    python_bin: str | os.PathLike[str] | None = None,
    timeout_ms: int = 30_000,
) -> str:
    """Framework-independent handler core (tested with the real qat binary)."""
    result = run_guarded_write_doc(
        workspace,
        target,
        text,
        commit=commit,
        policy=policy,
        on_block=on_block,
        home=home,
        preview=preview,
        qat_bin=qat_bin,
        python_bin=python_bin,
        timeout_ms=timeout_ms,
    )
    return format_guard_result(result)


def make_pre_tool_use_hook(
    deny_tools: str = DIRECT_WRITE_TOOLS,
) -> Callable[..., Any]:
    """Return an async ``PreToolUse`` callback that denies direct write tools.

    The callback returns the documented ``hookSpecificOutput`` block with
    ``permissionDecision: "deny"`` for matching tool names and ``{}`` (no
    opinion) otherwise. It is pure Python and is tested directly; its
    registration with the SDK is sample-only. Pair it with
    ``HookMatcher(..., on_failure="block")`` so a crashing hook cannot silently
    allow the call.
    """

    async def protect_direct_writes(input_data: Any, tool_use_id: Any, context: Any) -> dict[str, Any]:
        if not isinstance(input_data, dict):
            return {}
        if input_data.get("hook_event_name") != "PreToolUse":
            return {}
        tool_name = str(input_data.get("tool_name") or "")
        if tool_name and _matches_tool(tool_name, deny_tools):
            return {
                "systemMessage": (
                    "Direct write/shell tools are disabled for this guarded workspace."
                ),
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": (
                        f"Direct tool '{tool_name}' is not allowed for this workspace. "
                        f"Use the guarded MCP tool '{GUARDED_TOOL_NAME}' (mcp__"
                        f"{DEFAULT_SERVER_NAME}__{GUARDED_TOOL_NAME}), which runs the "
                        "action in a QAT Aegis trial and returns a verified receipt."
                    ),
                },
            }
        return {}

    return protect_direct_writes


def _matches_tool(tool_name: str, matcher: str) -> bool:
    """Match the pipe-separated exact names used by the sample matcher."""
    names = [part for part in matcher.split("|") if part]
    return tool_name in names


def build_guarded_mcp_server(
    workspace: str | os.PathLike[str],
    *,
    server_name: str = DEFAULT_SERVER_NAME,
    commit: bool = False,
    policy: Any = None,
    on_block: Any = None,
    home: str | os.PathLike[str] | None = None,
    preview: bool = False,
    qat_bin: str | os.PathLike[str] | None = None,
    python_bin: str | os.PathLike[str] | None = None,
    timeout_ms: int = 30_000,
) -> Any:
    """Build an in-process MCP server exposing the guarded ``write_doc`` tool.

    NOT executed against the Claude Agent SDK on the build host. Pass the
    result to ``ClaudeAgentOptions(mcp_servers={server_name: server})`` or use
    :func:`build_claude_options`.
    """
    from claude_agent_sdk import create_sdk_mcp_server, tool  # type: ignore[import-not-found]

    @tool(
        GUARDED_TOOL_NAME,
        "Write a documentation file under docs/ (or source under src/) through a QAT Aegis trial. "
        "Returns JSON with the policy decision, effects, verification status and proof paths.",
        {"target": str, "text": str},
    )
    async def write_doc(args: dict[str, Any]) -> dict[str, Any]:
        payload = await asyncio.to_thread(
            guarded_write_doc,
            workspace,
            str(args["target"]),
            str(args["text"]),
            commit=commit,
            policy=policy,
            on_block=on_block,
            home=home,
            preview=preview,
            qat_bin=qat_bin,
            python_bin=python_bin,
            timeout_ms=timeout_ms,
        )
        return {"content": [{"type": "text", "text": payload}]}

    return create_sdk_mcp_server(name=server_name, version="1.0.0", tools=[write_doc])


def build_claude_options(
    workspace: str | os.PathLike[str],
    *,
    server_name: str = DEFAULT_SERVER_NAME,
    keep_builtins: bool = False,
    deny_direct_writes: bool = True,
    commit: bool = False,
    policy: Any = None,
    on_block: Any = None,
    home: str | os.PathLike[str] | None = None,
    preview: bool = False,
    qat_bin: str | os.PathLike[str] | None = None,
    python_bin: str | os.PathLike[str] | None = None,
    timeout_ms: int = 30_000,
) -> Any:
    """Build ``ClaudeAgentOptions`` wired to the guarded in-process server.

    NOT executed against the Claude Agent SDK on the build host.

    By default all built-in tools are removed (``tools=[]``), so the agent can
    only call the guarded MCP tool. With ``keep_builtins=True`` built-ins remain
    available and the ``PreToolUse`` hook denies direct write/shell tools.
    """
    from claude_agent_sdk import ClaudeAgentOptions, HookMatcher  # type: ignore[import-not-found]

    server = build_guarded_mcp_server(
        workspace,
        server_name=server_name,
        commit=commit,
        policy=policy,
        on_block=on_block,
        home=home,
        preview=preview,
        qat_bin=qat_bin,
        python_bin=python_bin,
        timeout_ms=timeout_ms,
    )
    kwargs: dict[str, Any] = {
        "mcp_servers": {server_name: server},
        "allowed_tools": [f"mcp__{server_name}__{GUARDED_TOOL_NAME}"],
    }
    if not keep_builtins:
        kwargs["tools"] = []
    if deny_direct_writes:
        kwargs["hooks"] = {
            "PreToolUse": [
                HookMatcher(
                    matcher=DIRECT_WRITE_TOOLS,
                    hooks=[make_pre_tool_use_hook()],
                    on_failure="block",
                )
            ]
        }
    return ClaudeAgentOptions(**kwargs)
