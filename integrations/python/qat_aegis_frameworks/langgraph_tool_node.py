"""LangGraph tool-node integration pattern.

STATUS
------
* Tested: ``guarded_write_doc`` and ``guard_result_payload`` run against the
  real qat binary in ``integrations/python/tests/test_adapters.py``.
* Sample only: ``build_langgraph_tool`` was **not executed against LangGraph**
  on the build host (``langchain-core`` / ``langgraph`` were not installed).
  It uses the public ``@tool`` decorator from ``langchain_core.tools`` and
  ``ToolNode`` from ``langgraph.prebuilt``.

LangGraph executes a tool node when the model emits a tool call. The guard
lives inside the tool body, so a tool call that mutates files is first run in
the qat trial; the tool returns the Aegis decision, effect list and proof
paths to the graph. Only the command returned by the guard executes in the
trial; the graph process itself is not sandboxed.
"""
from __future__ import annotations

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


def build_langgraph_tool(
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
) -> tuple[Any, Any]:
    """Return ``(write_doc_tool, ToolNode([write_doc_tool]))``.

    NOT executed against LangGraph on the build host. Add the returned tool to
    the model's ``tools`` (``model.bind_tools([write_doc_tool])``) and the
    returned node to the graph, for example
    ``builder.add_node("tools", tool_node)``.
    """
    from langchain_core.tools import tool  # type: ignore[import-not-found]
    from langgraph.prebuilt import ToolNode  # type: ignore[import-not-found]

    @tool
    def write_doc(target: str, text: str) -> str:
        """Write a documentation file under docs/ (or source under src/) through a QAT Aegis trial.

        The write runs in a disposable trial copy of the workspace and is judged
        by the QAT effect policy. The result is JSON containing the decision,
        observed effects, verification status and proof/bundle paths. The real
        workspace is only modified when the operator explicitly enabled commit.
        """
        return guarded_write_doc(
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

    return write_doc, ToolNode([write_doc])
