#!/usr/bin/env python3
"""LangChain / LangGraph tool wrapper.

Works with any object that exposes `.name` and `.invoke(arguments)`.
No LangChain install is required to run the unit tests.
"""

from __future__ import annotations

from typing import Any, Callable

from qat_shield import ReceiptChain, evaluate


class QatBlocked(PermissionError):
    """Raised when QAT Shield blocks a tool call."""


class QatToolGuard:
    def __init__(self, tool: Any, chain: ReceiptChain | None = None) -> None:
        self.tool = tool
        self.chain = chain or ReceiptChain()
        self.name = getattr(tool, "name", tool.__class__.__name__)

    def invoke(self, arguments: Any) -> Any:
        decision = evaluate(self.name, arguments)
        receipt = self.chain.append(self.name, arguments, decision)
        if decision["decision"] == "block":
            raise QatBlocked(
                f"QAT Shield blocked {self.name} ({', '.join(decision['rule_ids'])}); "
                f"receipt {receipt['entry_hash']}"
            )
        invoke: Callable[[Any], Any] = getattr(self.tool, "invoke")
        return invoke(arguments)


def wrap_tools(tools: list[Any], chain: ReceiptChain | None = None) -> list[QatToolGuard]:
    shared = chain or ReceiptChain()
    return [QatToolGuard(tool, shared) for tool in tools]
