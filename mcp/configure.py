#!/usr/bin/env python3
"""Print (or, with --apply, write) a copy-paste MCP config for the QAT server.

Safe defaults: **prints only**. `--apply` writes/merges a local `.mcp.json` in
the repo root (or --target) — never touches global configs, never runs a shell.

    python mcp/configure.py --print          # show Claude Code / Cursor / Windsurf snippets
    python mcp/configure.py --print --json   # machine-readable block
    python mcp/configure.py --apply          # write/merge ./.mcp.json (explicit opt-in)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "mcp" / "qat_mcp_server.py"


def find_qat() -> str:
    names = ("qat.exe", "qat") if os.name == "nt" else ("qat", "qat.exe")
    candidates = [ROOT / name for name in names]
    for folder in (ROOT / "target" / "release", ROOT / "target" / "debug", ROOT / "dist" / "qat"):
        candidates.extend(folder / name for name in names)
    for path in candidates:
        if path.exists():
            return str(path)
    return "qat"


def server_entry() -> dict:
    return {"command": "python", "args": [str(SERVER)], "env": {"QAT_BIN": find_qat()}}


def main() -> int:
    ap = argparse.ArgumentParser(description="QAT MCP config printer (no side effects unless --apply)")
    ap.add_argument("--print", dest="do_print", action="store_true", help="print copy-paste configs (default)")
    ap.add_argument("--json", action="store_true", help="print only the JSON block")
    ap.add_argument("--apply", action="store_true", help="write/merge ./.mcp.json (explicit opt-in)")
    ap.add_argument("--target", default=str(ROOT / ".mcp.json"), help="where --apply writes (default ./.mcp.json)")
    args = ap.parse_args()

    entry = server_entry()
    block = {"mcpServers": {"qat": entry}}
    pretty = json.dumps(block, indent=2, ensure_ascii=False)

    if args.apply:
        target = Path(args.target)
        if target.exists():
            try:
                old = json.loads(target.read_text(encoding="utf-8"))
            except Exception:
                print(f"refusing to overwrite unparsable {target}", file=sys.stderr)
                return 2
            old.setdefault("mcpServers", {})["qat"] = entry
            block = old
            pretty = json.dumps(block, indent=2, ensure_ascii=False)
        target.write_text(pretty + "\n", encoding="utf-8")
        print(f"wrote {target} (mcpServers.qat) — restart your MCP client to pick it up.")
        return 0

    if args.json:
        print(pretty)
        return 0

    print("QAT MCP — wire the local `qat` server (5 tools) into your agent harness\n")
    print("1) Claude Code (recommended, one command):")
    print(f'   claude mcp add qat -- python "{SERVER}"')
    print(f'   # set QAT_BIN in that environment if qat is not at {find_qat()}\n')
    print("2) Cursor  →  .cursor/mcp.json  (or ~/.cursor/mcp.json):")
    print(pretty)
    print("\n3) Windsurf  →  ~/.codeium/windsurf/mcp_config.json:")
    print(pretty)
    print("\n4) Generic .mcp.json in this repo root: same JSON block.")
    print("\nTools: qat_doctor · qat_brain_decide · qat_scope_check · qat_ledger_verify · qat_proof_verify")
    print("Read-only/local only; no network; no credentials. Docs: mcp/README.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
