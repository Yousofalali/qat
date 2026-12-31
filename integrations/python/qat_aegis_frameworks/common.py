"""Framework-agnostic helpers shared by the sample adapters.

This module and the ``guarded_write_doc`` handler cores in the adapter modules
are tested end-to-end against the real qat binary. The framework decorators
themselves are not (the frameworks are not installed on the build host).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from qat_aegis_guard import GuardContext, GuardResult, ToolAction, guard_tool

#: Workspace-relative Python tool copied into the qat trial with the workspace.
WRITE_DOC_SCRIPT = "scripts/write_doc.py"


def build_write_doc_action(ctx: GuardContext, target: str, text: str) -> ToolAction:
    """Build the action that runs the sample workspace tool inside the trial.

    No filesystem write happens here. qat executes the returned Python command
    in its confined trial copy; ``target`` is passed as a single argv item, so
    it is never interpreted by a shell.
    """
    return ctx.python(WRITE_DOC_SCRIPT, target, text)


def run_guarded_write_doc(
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
) -> GuardResult:
    """Run the sample ``write_doc`` tool through qat Aegis (trial by default)."""
    return guard_tool(
        "write_doc",
        lambda ctx: build_write_doc_action(ctx, target, text),
        workspace=workspace,
        commit=commit,
        policy=policy,
        on_block=on_block,
        home=home,
        preview=preview,
        qat_bin=qat_bin,
        python_bin=python_bin,
        timeout_ms=timeout_ms,
    )


def guard_result_payload(result: GuardResult) -> dict[str, Any]:
    """Compact, JSON-serialisable tool result that an agent can read."""
    if result.blocked:
        status = "blocked"
        note = (
            "Policy refused the action. The real workspace was not changed. "
            "Do not retry with a weakened policy without operator approval."
        )
    elif not result.ok:
        status = "failed"
        note = (
            "The transaction did not complete successfully (commit failure or "
            "invalid bundle). Inspect the bundle and commit error; the real "
            "workspace may need operator attention."
        )
    elif result.committed:
        status = "committed"
        note = "Allowed effects were applied to the real workspace."
    elif result.dry_run:
        status = "allowed_trial"
        note = (
            "Allowed in the trial copy only. No real workspace files were "
            "changed. Re-run with commit=True after operator approval to apply."
        )
    else:
        status = "allowed"
        note = "Allowed; inspect commit_status to see whether effects were applied."
    return {
        "tool": result.name,
        "status": status,
        "ok": result.ok,
        "allowed": result.allowed,
        "committed": result.committed,
        "commit_status": result.commit_status,
        "reasons": result.reasons,
        "effects": [
            {
                "path": effect.get("path"),
                "kind": effect.get("kind"),
                "allowed": effect.get("allowed"),
                "reasons": effect.get("reasons") or [],
                "bytes_changed": effect.get("bytes_changed"),
            }
            for effect in result.effects
        ],
        "verified": result.verified,
        "key_pinned": result.key_pinned,
        "receipt_id": result.receipt_id,
        "public_key": result.public_key,
        "bundle": str(result.bundle),
        "proof": str(result.proof),
        "note": note,
    }


def format_guard_result(result: GuardResult) -> str:
    """Render a tool result as deterministic JSON text for the model/operator."""
    return json.dumps(guard_result_payload(result), ensure_ascii=False, sort_keys=True)


def tool_argument_hint() -> str:
    """The default interpreter a copied adapter will use under qat."""
    return sys.executable


def default_workspace() -> Path:
    """The example workspace shipped with this repo (copy before running)."""
    return Path(__file__).resolve().parents[2] / "examples" / "fixtures" / "workspace"
