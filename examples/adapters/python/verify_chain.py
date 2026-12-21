#!/usr/bin/env python3
"""Verify a QAT SHA-256 receipt chain offline. Exit 0 on PASS, 1 on TAMPER DETECTED."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qat_shield import load_bundle, verify_chain


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("chain", type=Path, help="Path to a qat.receipt-chain/1 JSON file")
    args = parser.parse_args(argv)
    report = verify_chain(load_bundle(args.chain))
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
