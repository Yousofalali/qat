#!/usr/bin/env python3
"""Claude Code / Cursor / Cline pre-tool hook.

Reads one JSON object from stdin, evaluates the QAT Shield policy, appends a
SHA-256 receipt, and exits 0 to allow or 2 to block. Malformed input fails closed.

Accepted shapes:
  {"tool_name": "Bash", "tool_input": {"command": "..."}}
  {"tool": "Bash", "arguments": {"command": "..."}}
  {"name": "Bash", "args": {"command": "..."}}
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from qat_shield import ReceiptChain, evaluate


def parse_event(payload: object) -> tuple[str, object]:
    if not isinstance(payload, dict):
        raise ValueError("hook payload must be a JSON object")
    tool = payload.get("tool_name") or payload.get("tool") or payload.get("name")
    arguments = payload.get("tool_input")
    if arguments is None:
        arguments = payload.get("arguments")
    if arguments is None:
        arguments = payload.get("args")
    if arguments is None:
        arguments = payload.get("input")
    if not isinstance(tool, str):
        raise ValueError("hook payload is missing a tool name")
    return tool, arguments if arguments is not None else {}


def main() -> int:
    raw = sys.stdin.read()
    chain_path = Path(os.environ.get("QAT_RECEIPT_CHAIN", ".qat/session.receipts.json"))
    try:
        payload = json.loads(raw) if raw.strip() else None
        tool, arguments = parse_event(payload)
    except (json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"QAT Shield blocked malformed hook input: {exc}\n")
        return 2

    decision = evaluate(tool, arguments)
    chain = ReceiptChain(chain_path)
    receipt = chain.append(tool, arguments, decision)
    sys.stderr.write(
        json.dumps(
            {
                "decision": decision["decision"],
                "rule_ids": decision["rule_ids"],
                "entry_hash": receipt["entry_hash"],
                "seq": receipt["seq"],
            }
        )
        + "\n"
    )
    return int(decision["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
