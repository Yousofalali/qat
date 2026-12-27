"""OpenAI Agents SDK function-tool integration pattern.

STATUS
------
* Tested: ``guarded_write_doc`` (real qat binary) in
  ``integrations/python/tests/test_adapters.py``.
* Sample only: ``build_openai_tool`` / ``build_openai_agent`` were **not
  executed against the OpenAI Agents SDK** on the build host (``openai-agents``
  was not installed). They use ``function_tool`` and ``Agent`` from the
  ``agents`` package.

The function tool is async and offloads the blocking qat subprocess to a
worker thread with ``asyncio.to_thread``, so the agent's event loop is not
blocked while the trial and proof run.
"""
from __future__ import annotations

import asyncio
import os
from typing import Any

from .common import format_guard_result, run_guarded_write_doc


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


def build_openai_tool(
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
) -> Any:
    """Return an OpenAI Agents SDK ``FunctionTool``. NOT executed against the SDK."""
    from agents import function_tool  # type: ignore[import-not-found]

    @function_tool
    async def write_doc(target: str, text: str) -> str:
        """Write a documentation file under docs/ (or source under src/) through a QAT Aegis trial.

        The write runs in a disposable trial copy and is judged by the QAT
        effect policy. Returns JSON with the decision, observed effects,
        verification status and proof/bundle paths. The real workspace is only
        modified when commit was explicitly enabled by the operator.
        """
        return await asyncio.to_thread(
            guarded_write_doc,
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

    return write_doc


def build_openai_agent(
    workspace: str | os.PathLike[str],
    *,
    model: str | None = None,
    commit: bool = False,
    policy: Any = None,
    on_block: Any = None,
    home: str | os.PathLike[str] | None = None,
    preview: bool = False,
    qat_bin: str | os.PathLike[str] | None = None,
    python_bin: str | os.PathLike[str] | None = None,
    timeout_ms: int = 30_000,
) -> Any:
    """Return an ``Agent`` whose only file-write tool is Aegis-guarded.

    NOT executed against the OpenAI Agents SDK on the build host. Built-in
    shell/file-edit tools are intentionally not attached here; add other tools
    explicitly if the agent needs them.
    """
    from agents import Agent  # type: ignore[import-not-found]

    write_doc = build_openai_tool(
        workspace,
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
        "name": "QAT Aegis guarded docs agent",
        "instructions": (
            "Use write_doc to edit docs/ or src/ files. Report the QAT Aegis "
            "decision and proof/bundle paths from the tool result. A blocked "
            "result means the real workspace was not changed."
        ),
        "tools": [write_doc],
    }
    if model is not None:
        kwargs["model"] = model
    return Agent(**kwargs)
