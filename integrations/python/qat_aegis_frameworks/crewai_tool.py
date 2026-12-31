"""CrewAI tool integration pattern.

STATUS
------
* Tested: ``guarded_write_doc`` (real qat binary) in
  ``integrations/python/tests/test_adapters.py``.
* Sample only: ``build_crewai_tool`` was **not executed against CrewAI** on the
  build host (``crewai`` was not installed). It uses the public ``@tool``
  decorator from ``crewai.tools``.

For an upstream contribution to ``crewAIInc/crewAI-tools``, the repository's
``BUILDING_TOOLS.md`` expects a ``BaseTool`` subclass under
``crewai_tools/tools/<name>/`` with an ``args_schema``, tests and a README.
This file is a recipe for application code, not a submission to that repo.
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


def build_crewai_tool(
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
    """Return a CrewAI tool that routes writes through QAT Aegis.

    NOT executed against CrewAI on the build host. Pass the result in the
    ``tools=[...]`` list of a ``crewai.Agent``.
    """
    from crewai.tools import tool  # type: ignore[import-not-found]

    @tool("write_doc")
    def write_doc(target: str, text: str) -> str:
        """Write a documentation file under docs/ (or source under src/) through a QAT Aegis trial.

        The write runs in a disposable trial copy and is judged by the QAT
        effect policy. Returns JSON with the decision, observed effects,
        verification status and proof/bundle paths. The real workspace is only
        modified when commit was explicitly enabled by the operator.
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

    return write_doc
