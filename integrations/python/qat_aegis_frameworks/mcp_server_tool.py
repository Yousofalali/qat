"""MCP server tool integration pattern (official MCP Python SDK).

STATUS
------
* Tested: ``guarded_write_doc`` (real qat binary) in
  ``integrations/python/tests/test_adapters.py``.
* Sample only: ``build_mcp_server`` was **not executed against the MCP Python
  SDK** on the build host (``mcp`` was not installed).

API note (verified against the MCP Python SDK docs in December 2026): v2
renamed the high-level server class from ``FastMCP`` to ``MCPServer`` and moved
the import to ``mcp.server``; the v1 ``mcp.server.fastmcp`` path is gone in v2.
This adapter imports v2 first and falls back to the v1 class so the same file
works with either major line. ``@mcp.tool()`` accepts a sync function in both;
in v2 sync tool handlers run on a worker thread, which is what the blocking
qat subprocess needs.

Run the returned server with ``mcp.run()`` (stdio by default). The server
process is not sandboxed; the guarded action is.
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


def _server_class() -> Any:
    try:
        from mcp.server import MCPServer  # type: ignore[import-not-found]

        return MCPServer
    except ImportError:
        from mcp.server.fastmcp import FastMCP  # type: ignore[import-not-found]

        return FastMCP


def build_mcp_server(
    workspace: str | os.PathLike[str],
    *,
    server_name: str = "qat-guarded-workspace",
    commit: bool = False,
    policy: Any = None,
    on_block: Any = None,
    home: str | os.PathLike[str] | None = None,
    preview: bool = False,
    qat_bin: str | os.PathLike[str] | None = None,
    python_bin: str | os.PathLike[str] | None = None,
    timeout_ms: int = 30_000,
) -> Any:
    """Return an MCP server with one guarded ``write_doc`` tool.

    NOT executed against the MCP SDK on the build host. The returned object
    exposes ``.tool()`` and ``.run()``; mount it in your MCP host.
    """
    server_cls = _server_class()
    mcp = server_cls(server_name)

    @mcp.tool()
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

    return mcp
