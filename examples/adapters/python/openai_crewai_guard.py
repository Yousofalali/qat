#!/usr/bin/env python3
"""OpenAI Agents SDK / CrewAI guard hooks.

These functions do not import either SDK. Pass them the tool name and arguments
from `on_tool_start`, a function-tool wrapper, or a CrewAI before-tool callback.
"""

from __future__ import annotations

from typing import Any

from qat_shield import ReceiptChain, evaluate

_CHAIN = ReceiptChain()


def guard_tool_call(tool_name: str, arguments: Any, chain: ReceiptChain | None = None) -> dict[str, Any]:
    ledger = chain or _CHAIN
    decision = evaluate(tool_name, arguments)
    receipt = ledger.append(tool_name, arguments, decision)
    allowed = decision["decision"] != "block"
    return {
        "allowed": allowed,
        "decision": decision["decision"],
        "rule_ids": decision["rule_ids"],
        "receipt": receipt,
        "hook_exit_code": decision["exit_code"],
    }


def openai_agents_guard(tool_name: str, arguments: Any) -> dict[str, Any]:
    """Return value suitable for an OpenAI Agents SDK tool guard."""
    result = guard_tool_call(tool_name, arguments)
    if not result["allowed"]:
        result["reject"] = True
        result["reason"] = "QAT Shield blocked this tool call"
    return result


def crewai_before_tool(tool_name: str, arguments: Any) -> bool:
    """CrewAI-style callback: True lets the tool run, False stops it."""
    return bool(guard_tool_call(tool_name, arguments)["allowed"])
