#!/usr/bin/env python3
"""Offline verifier for QAT Shield SHA-256 receipt bundles.

Standard library only. Recomputes each receipt hash from the canonical JSON
preimage (sorted keys, no extra whitespace) and checks the prev_hash chain.

Without --expected-head, a PASS is consistency-only: an editor who recomputes
every downstream hash can rewrite the bundle. Pin the head from an independent
channel when authenticity matters.

Exit 0 and print PASS when the bundle is intact.
Exit 1 and print ``FAIL — hash mismatch at receipt #N`` on the first break.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

BUNDLE_SCHEMA = "qat.shield.receipt-bundle/1"
GENESIS = "0" * 64


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_bundle(
    bundle: dict[str, Any], expected_head: str | None = None
) -> tuple[bool, str]:
    if bundle.get("schema") != BUNDLE_SCHEMA:
        return False, f"FAIL — unsupported schema {bundle.get('schema')!r}"
    receipts = bundle.get("receipts")
    if not isinstance(receipts, list):
        return False, "FAIL — receipts[] missing"
    if bundle.get("count") != len(receipts):
        return False, "FAIL — receipt count mismatch"
    prev = GENESIS
    for position, receipt in enumerate(receipts):
        if not isinstance(receipt, dict):
            return False, f"FAIL — hash mismatch at receipt #{position + 1}"
        index = int(receipt.get("index") or (position + 1))
        if receipt.get("prev_hash") != prev:
            return False, f"FAIL — hash mismatch at receipt #{index}"
        stored = receipt.get("receipt_hash")
        preimage = dict(receipt)
        preimage.pop("receipt_hash", None)
        computed = sha256_hex(canonical_json(preimage))
        if computed != stored:
            return False, f"FAIL — hash mismatch at receipt #{index}"
        prev = str(stored)
    head = bundle.get("head")
    if receipts and head not in (None, prev):
        return False, f"FAIL — hash mismatch at receipt #{len(receipts)}"
    if expected_head is not None and expected_head != head:
        return False, "FAIL — pinned head mismatch"
    return True, "PASS"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="Path to a Shield receipt bundle")
    parser.add_argument(
        "--expected-head",
        help="Pin the expected 64-hex bundle head from an independent channel",
    )
    args = parser.parse_args(argv)
    raw = args.bundle.read_text(encoding="utf-8")
    bundle = json.loads(raw)
    ok, status = verify_bundle(bundle, args.expected_head)
    print(status)
    if ok:
        print(f"receipts {bundle.get('count')}  head {bundle.get('head')}")
        if args.expected_head is None:
            print("consistency-only: pass --expected-head <64-hex> to pin the bundle head")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
